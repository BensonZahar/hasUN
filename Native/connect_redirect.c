/*
 * connect_redirect.dll — отдельная библиотека: при вызове connect() из игрового exe
 * подменяет адрес назначения на фиксированный IP:порт (тестовый сервер), какой бы сервер
 * игрок/клиент ни выбрал в игровом браузере серверов.
 *
 * Это НЕ прокси системной DLL (как version.dll) — у неё нет экспортов для пересылки.
 * Грузится через LoadLibrary из version_proxy.c (см. integration-note.txt), поэтому
 * единственная точка входа — ConnectRedirect_Install().
 *
 * Техника: ищем в таблице импорта основного exe запись WS2_32.dll!connect и подменяем
 * адрес в IAT на свой хук — тот же приём, которым в version_proxy.c уже подменяется
 * GetCommandLineW (см. patch_getcmdline_iat). Хук переписывает sockaddr_in на целевой
 * IP:порт и уже с ним вызывает настоящий connect().
 *
 * ВАЖНО (ограничение метода): IAT-патч ловит только те вызовы connect(), которые exe
 * резолвит статически через свою таблицу импорта. Если движок резолвит connect() в
 * рантайме через GetProcAddress, либо игровое соединение вообще не вызывает connect()
 * (например, чистый UDP через sendto без явного connect на сокете), этот хук ничего
 * не поймает — тогда в connect_redirect.log не появится ни одной строки даже при
 * реальном подключении к серверу. План Б в этом случае — не патчить IAT, а поставить
 * инлайн-хук прямо на экспортированную функцию WS2_32.dll!connect (как SendChatInput
 * в version_proxy.c), но для этого нужно сначала снять дамп первых ~20 байт реальной
 * connect() из вашего ws2_32.dll (например IDA/x64dbg) — пришлите мне эти байты, и я
 * соберу PROLOGUE-сигнатуру под них, как уже сделано для чата.
 *
 * Конфиг (необязательно, можно не создавать — тогда берутся значения по умолчанию):
 *   connect_redirect.txt      рядом с exe, одна строка "IP:PORT"
 *   connect_redirect_off.txt  рядом с exe — если файл есть, редирект выключается без пересборки
 *
 * Сборка: cl /nologo /utf-8 /LD /O2 /MT /W3 connect_redirect.c /Fe:connect_redirect.dll /link /MACHINE:X64 ws2_32.lib
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdlib.h>

#pragma comment(lib, "ws2_32.lib")

static wchar_t REDIRECT_IP[64] = L"195.18.27.226";
static int      REDIRECT_PORT  = 2963;
static volatile LONG g_redirect_on = 1;

/* ── папка exe + лог ── */
static void exe_dir(wchar_t *out, size_t cap)
{
    size_t len = GetModuleFileNameW(NULL, out, (DWORD)cap);
    if (len == 0 || len >= cap) { out[0] = 0; return; }
    while (len > 0 && out[len - 1] != L'\\' && out[len - 1] != L'/') len--;
    out[len] = 0;
}

static void rlog(const char *fmt, ...)
{
    wchar_t dir[MAX_PATH], path[MAX_PATH + 40];
    char line[400];
    int n; va_list ap; HANDLE h; DWORD w = 0;
    exe_dir(dir, MAX_PATH);
    _snwprintf(path, MAX_PATH + 40, L"%ls\\connect_redirect.log", dir);
    path[MAX_PATH + 39] = 0;
    va_start(ap, fmt);
    n = vsnprintf(line, sizeof(line) - 2, fmt, ap);
    va_end(ap);
    if (n < 0) return;
    if (n > (int)sizeof(line) - 3) n = (int)sizeof(line) - 3;
    line[n++] = '\n';
    h = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                     OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, line, (DWORD)n, &w, NULL); CloseHandle(h); }
}

/* ── конфиг рядом с exe ── */
static void load_config(void)
{
    wchar_t dir[MAX_PATH], path[MAX_PATH + 40];
    HANDLE h; char buf[128]; DWORD got = 0; char *colon;
    exe_dir(dir, MAX_PATH);

    _snwprintf(path, MAX_PATH + 40, L"%ls\\connect_redirect_off.txt", dir); path[MAX_PATH + 39] = 0;
    if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) { InterlockedExchange(&g_redirect_on, 0); return; }

    _snwprintf(path, MAX_PATH + 40, L"%ls\\connect_redirect.txt", dir); path[MAX_PATH + 39] = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return;
    ReadFile(h, buf, sizeof(buf) - 1, &got, NULL);
    CloseHandle(h);
    buf[got] = 0;
    colon = strchr(buf, ':');
    if (colon) {
        *colon = 0;
        MultiByteToWideChar(CP_UTF8, 0, buf, -1, REDIRECT_IP, 64);
        REDIRECT_PORT = atoi(colon + 1);
    }
}

/* ── хук connect() ── */
typedef int (WSAAPI *connect_t)(SOCKET, const struct sockaddr *, int);
static connect_t g_orig_connect = NULL;

static int WSAAPI hook_connect(SOCKET s, const struct sockaddr *name, int namelen)
{
    struct sockaddr_in redirected;
    if (g_redirect_on && name && namelen >= (int)sizeof(struct sockaddr_in) && name->sa_family == AF_INET) {
        char ip_a[64];
        WideCharToMultiByte(CP_UTF8, 0, REDIRECT_IP, -1, ip_a, sizeof(ip_a), NULL, NULL);
        memset(&redirected, 0, sizeof(redirected));
        redirected.sin_family = AF_INET;
        redirected.sin_port = htons((u_short)REDIRECT_PORT);
        redirected.sin_addr.s_addr = inet_addr(ip_a);
        rlog("connect() перехвачен -> %s:%d", ip_a, REDIRECT_PORT);
        return g_orig_connect(s, (struct sockaddr *)&redirected, sizeof(redirected));
    }
    return g_orig_connect(s, name, namelen);
}

/* ── патч IAT основного exe: WS2_32.dll!connect -> hook_connect (тот же приём, что для GetCommandLineW) ── */
static int patch_connect_iat(void)
{
    uint8_t *mod = (uint8_t *)GetModuleHandleW(NULL);
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)mod;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(mod + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_IMPORT_DESCRIPTOR *imp;
    int patched = 0;

    if (!dd->VirtualAddress) return 0;
    imp = (IMAGE_IMPORT_DESCRIPTOR *)(mod + dd->VirtualAddress);
    __try {
        for (; imp->Name; imp++) {
            IMAGE_THUNK_DATA64 *oft = (IMAGE_THUNK_DATA64 *)(mod + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
            IMAGE_THUNK_DATA64 *ft  = (IMAGE_THUNK_DATA64 *)(mod + imp->FirstThunk);
            for (; oft->u1.AddressOfData; oft++, ft++) {
                IMAGE_IMPORT_BY_NAME *ibn;
                if (IMAGE_SNAP_BY_ORDINAL64(oft->u1.Ordinal)) continue;
                ibn = (IMAGE_IMPORT_BY_NAME *)(mod + oft->u1.AddressOfData);
                if (strcmp((const char *)ibn->Name, "connect") == 0) {
                    DWORD old = 0;
                    if (!g_orig_connect) g_orig_connect = (connect_t)(uintptr_t)ft->u1.Function;
                    if (VirtualProtect(&ft->u1.Function, sizeof(ft->u1.Function), PAGE_READWRITE, &old)) {
                        ft->u1.Function = (ULONGLONG)(uintptr_t)&hook_connect;
                        VirtualProtect(&ft->u1.Function, sizeof(ft->u1.Function), old, &old);
                        patched++;
                    }
                }
            }
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) { }
    return patched;
}

/* ── точка входа: вызывается из version_proxy.c после LoadLibrary(L"connect_redirect.dll") ── */
__declspec(dllexport) int __cdecl ConnectRedirect_Install(void)
{
    int n;
    char ip_a[64];
    load_config();
    n = patch_connect_iat();
    WideCharToMultiByte(CP_UTF8, 0, REDIRECT_IP, -1, ip_a, sizeof(ip_a), NULL, NULL);
    if (n > 0) {
        rlog("установлено (IAT-патч): connect() -> %s:%d, записей пропатчено: %d, redirect_on=%ld",
             ip_a, REDIRECT_PORT, n, g_redirect_on);
    } else {
        rlog("WS2_32.dll!connect НЕ найден в таблице импорта exe — хук не установлен. "
             "Либо движок резолвит connect() динамически, либо подключение идёт без connect() "
             "(голый sendto на UDP). Нужен инлайн-хук на экспорт ws2_32.dll — см. комментарий вверху файла.");
    }
    return n;
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(h);
    return TRUE;
}
