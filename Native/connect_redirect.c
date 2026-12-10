/*
 * connect_redirect.dll — перенаправляет подключение игры на фиксированный сервер IP:PORT,
 * какой бы сервер ни был выбран в игре.
 *
 * Почему прошлая версия не работала (по connect_redirect.log и разбору exe):
 *  1. HassleOnline-Win64-Shipping.exe импортирует функции WS2_32.dll ПО ОРДИНАЛАМ, а не по
 *     именам: connect = #4, recvfrom = #17, sendto = #20. Старый патч IAT пропускал все
 *     ординальные записи (IMAGE_SNAP_BY_ORDINAL64 -> continue) и искал строку "connect",
 *     поэтому ничего не находил.
 *  2. Но даже пойманный connect() ничего бы не дал: игровое соединение идёт через плагин
 *     RakNet (SLikeNet, Plugins/RakNet/.../RakNetSocket2_Windows_Linux.cpp) поверх UDP —
 *     это sendto()/recvfrom() без connect(). connect() используют только TCP-вещи
 *     (HTTP, websocket и т.п.). Поэтому инлайн-хук на ws2_32!connect («план Б») тоже не нужен.
 *
 * Что делает эта версия:
 *  - патчит IAT exe и по ординалам, и по именам: connect / sendto / recvfrom;
 *  - UDP: ловит пакет начала RakNet-подключения (OFFLINE_MESSAGE_DATA_ID сразу после
 *    первого байта — ID_OPEN_CONNECTION_REQUEST_1/2), запоминает адрес, к которому игра
 *    подключается, и все пакеты на этот адрес шлёт на целевой IP:PORT. В recvfrom() адрес
 *    отправителя ответов подменяется обратно на исходный — иначе RakNet выбросит ответы
 *    как пакеты от «чужого» адреса;
 *  - TCP connect() по умолчанию только логируется. tcp=<порт> перенаправляет TCP-подключения
 *    только на этот порт назначения (IP меняется, порт остаётся прежним), tcp=on — все.
 *  - в лог пишутся первые принятые от цели пакеты (адрес, размер, первый байт) — по ним видно,
 *    отвечает ли сервер вообще и что именно (0x06 = OPEN_CONNECTION_REPLY_1, 0x19 = версия
 *    протокола не совпала, 0x14 = нет свободных слотов, 0x17 = бан).
 *
 * Конфиг connect_redirect.txt рядом с exe (все строки необязательны, # — комментарий):
 *   195.18.27.226:2963   целевой сервер (порт 0 — оставить порт, выбранный игрой)
 *   udp=auto             auto — только RakNet-подключения (по умолчанию)
 *                        all  — любой не-локальный UDP (если auto ничего не поймал)
 *                        off  — UDP не трогать
 *   tcp=off              tcp=825 — перенаправлять TCP connect() только на порт 825;
 *                        tcp=on — перенаправлять весь TCP (сломает HTTPS, обычно не нужно)
 * connect_redirect_off.txt рядом с exe — выключить редирект без пересборки.
 *
 * Сборка: cl /nologo /utf-8 /LD /O2 /MT /W3 connect_redirect.c /Fe:connect_redirect.dll /link /MACHINE:X64 ws2_32.lib
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <stdarg.h>
#include <stdlib.h>

#pragma comment(lib, "ws2_32.lib")

/* ── настройки ── */
static char  g_ip_str[64] = "195.18.27.226";
static int   g_port       = 2963;
static ULONG g_ip_n       = 0;        /* целевой IP, сетевой порядок байт */
static int   g_udp_mode   = 1;        /* 0 off, 1 auto, 2 all */
static int   g_tcp_mode   = 0;        /* 0 off, -1 весь TCP, >0 только этот порт назначения */
static volatile LONG g_rx_logged = 0;
static volatile LONG g_tx_count = 0, g_rx_hits = 0, g_tx_err = 0;
static volatile LONG g_on = 1;

typedef struct { ULONG ip; USHORT port; } Addr4;   /* оба поля в сетевом порядке байт */

static CRITICAL_SECTION g_cs;
#define MAXMAP  32
#define MAXSEEN 64
static Addr4 g_map[MAXMAP];      static int g_nmap;         /* исходные адреса, которые перенаправляем */
static Addr4 g_seen_udp[MAXSEEN]; static int g_nseen_udp;   /* для лога: куда игра шлёт UDP */
static Addr4 g_seen_tcp[MAXSEEN]; static int g_nseen_tcp;
static Addr4 g_last_orig;
static volatile LONG g_have_last = 0;
static volatile LONG g_reply_logged = 0;

static const unsigned char RAKNET_MAGIC[16] = {
    0x00, 0xFF, 0xFF, 0x00, 0xFE, 0xFE, 0xFE, 0xFE, 0xFD, 0xFD, 0xFD, 0xFD, 0x12, 0x34, 0x56, 0x78
};

/* ── оригиналы из ws2_32.dll ── */
typedef int (WSAAPI *connect_t)(SOCKET, const struct sockaddr *, int);
typedef int (WSAAPI *sendto_t)(SOCKET, const char *, int, int, const struct sockaddr *, int);
typedef int (WSAAPI *recvfrom_t)(SOCKET, char *, int, int, struct sockaddr *, int *);
static connect_t  g_connect  = NULL;
static sendto_t   g_sendto   = NULL;
static recvfrom_t g_recvfrom = NULL;

/* ── папка exe + лог ── */
static void exe_dir(wchar_t *out, size_t cap)
{
    size_t len = GetModuleFileNameW(NULL, out, (DWORD)cap);
    if (len == 0 || len >= cap) { out[0] = 0; return; }
    while (len > 0 && out[len - 1] != L'\\' && out[len - 1] != L'/') len--;
    out[len] = 0;
}

/* лог вызывается изнутри хуков, поэтому обязан сохранять GetLastError/WSAGetLastError */
static void rlog(const char *fmt, ...)
{
    DWORD saved = GetLastError();
    wchar_t dir[MAX_PATH], path[MAX_PATH + 40];
    char line[512];
    int k, n, avail; va_list ap; HANDLE h; DWORD w = 0; SYSTEMTIME st;

    exe_dir(dir, MAX_PATH);
    _snwprintf(path, MAX_PATH + 40, L"%ls\\connect_redirect.log", dir);
    path[MAX_PATH + 39] = 0;

    GetLocalTime(&st);
    k = snprintf(line, sizeof(line), "[%02u:%02u:%02u.%03u] ",
                 st.wHour, st.wMinute, st.wSecond, st.wMilliseconds);
    if (k < 0) k = 0;
    avail = (int)sizeof(line) - k - 1;
    va_start(ap, fmt);
    n = vsnprintf(line + k, (size_t)avail, fmt, ap);
    va_end(ap);
    if (n < 0) n = 0;
    if (n >= avail) n = avail - 1;
    n += k;
    line[n++] = '\n';

    h = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                    OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) { WriteFile(h, line, (DWORD)n, &w, NULL); CloseHandle(h); }
    SetLastError(saved);
}

/* ── адреса ── */
static const char *fmt_addr(const Addr4 *a, char *out, size_t cap)
{
    const unsigned char *b = (const unsigned char *)&a->ip;
    snprintf(out, cap, "%u.%u.%u.%u:%u", b[0], b[1], b[2], b[3], (unsigned)ntohs(a->port));
    return out;
}

static int same(const Addr4 *a, const Addr4 *b) { return a->ip == b->ip && a->port == b->port; }

static int is_special(ULONG ip_n)   /* loopback, 0.x.x.x, multicast, broadcast — не трогаем */
{
    const unsigned char *b = (const unsigned char *)&ip_n;
    return b[0] == 127 || b[0] == 0 || b[0] >= 224;
}

static Addr4 target_for(const Addr4 *orig)
{
    Addr4 t;
    t.ip = g_ip_n;
    t.port = g_port ? htons((u_short)g_port) : orig->port;
    return t;
}

/* 1 — sockaddr_in, 2 — sockaddr_in6 с IPv4-mapped адресом (::ffff:a.b.c.d), 0 — не IPv4 */
static int get_v4(const struct sockaddr *sa, int len, Addr4 *out)
{
    if (!sa || len < (int)sizeof(struct sockaddr_in)) return 0;
    if (sa->sa_family == AF_INET) {
        const struct sockaddr_in *a = (const struct sockaddr_in *)sa;
        out->ip = a->sin_addr.s_addr; out->port = a->sin_port;
        return 1;
    }
    if (sa->sa_family == AF_INET6 && len >= (int)sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *a = (const struct sockaddr_in6 *)sa;
        const unsigned char *p = a->sin6_addr.s6_addr;
        int i;
        for (i = 0; i < 10; i++) if (p[i]) return 0;
        if (p[10] != 0xFF || p[11] != 0xFF) return 0;
        memcpy(&out->ip, p + 12, 4); out->port = a->sin6_port;
        return 2;
    }
    return 0;
}

static void put_v4(struct sockaddr *sa, int kind, const Addr4 *a)
{
    if (kind == 1) {
        struct sockaddr_in *s4 = (struct sockaddr_in *)sa;
        s4->sin_addr.s_addr = a->ip; s4->sin_port = a->port;
    } else if (kind == 2) {
        struct sockaddr_in6 *s6 = (struct sockaddr_in6 *)sa;
        memcpy(s6->sin6_addr.s6_addr + 12, &a->ip, 4); s6->sin6_port = a->port;
    }
}

/* ── таблицы (только под g_cs) ── */
static int list_has(const Addr4 *arr, int n, const Addr4 *a)
{
    int i;
    for (i = 0; i < n; i++) if (same(&arr[i], a)) return 1;
    return 0;
}

static int seen_first(Addr4 *arr, int *n, const Addr4 *a)   /* 1 — адрес встретился впервые */
{
    if (list_has(arr, *n, a)) return 0;
    if (*n < MAXSEEN) arr[(*n)++] = *a;
    return 1;
}

/* ── RakNet ── */
static int is_raknet_connect(const char *buf, int len)   /* ID_OPEN_CONNECTION_REQUEST_1/2: [id][magic]... */
{
    return buf && len >= 17 && memcmp(buf + 1, RAKNET_MAGIC, 16) == 0;
}

static int has_raknet_magic(const char *buf, int len)
{
    int i, lim;
    if (!buf || len < 16) return 0;
    lim = len - 16; if (lim > 40) lim = 40;
    for (i = 0; i <= lim; i++) if (memcmp(buf + i, RAKNET_MAGIC, 16) == 0) return 1;
    return 0;
}

/* ── хуки ── */
static int WSAAPI hook_sendto(SOCKET s, const char *buf, int len, int flags, const struct sockaddr *to, int tolen)
{
    Addr4 a, t;
    int kind = 0, redirect = 0;

    if (g_on && g_udp_mode && (kind = get_v4(to, tolen, &a)) != 0 && !is_special(a.ip)) {
        char sa[32], st[32];
        t = target_for(&a);
        EnterCriticalSection(&g_cs);
        if (seen_first(g_seen_udp, &g_nseen_udp, &a))
            rlog("UDP sendto -> %s (%d байт, первый байт 0x%02X%s)", fmt_addr(&a, sa, sizeof(sa)), len,
                 len > 0 ? (unsigned)(unsigned char)buf[0] : 0u,
                 has_raknet_magic(buf, len) ? ", RakNet offline-пакет" : "");
        if (!same(&a, &t)) {
            if (list_has(g_map, g_nmap, &a)) {
                redirect = 1;
            } else if (g_udp_mode == 2 || is_raknet_connect(buf, len)) {
                if (g_nmap < MAXMAP) g_map[g_nmap++] = a;
                redirect = 1;
                rlog("подключение к %s -> перенаправляю на %s", fmt_addr(&a, sa, sizeof(sa)), fmt_addr(&t, st, sizeof(st)));
            }
            if (redirect) { g_last_orig = a; InterlockedExchange(&g_have_last, 1); }
        }
        LeaveCriticalSection(&g_cs);
    }

    if (redirect) {
        struct sockaddr_storage ss;
        int sl = tolen < (int)sizeof(ss) ? tolen : (int)sizeof(ss);
        int r;
        LONG n;
        memset(&ss, 0, sizeof(ss));
        memcpy(&ss, to, (size_t)sl);
        put_v4((struct sockaddr *)&ss, kind, &t);
        r = g_sendto(s, buf, len, flags, (const struct sockaddr *)&ss, sl);
        if (r == SOCKET_ERROR) {
            DWORD e = (DWORD)WSAGetLastError();
            if (InterlockedIncrement(&g_tx_err) <= 5) rlog("sendto на цель вернул ошибку WSA %lu", (unsigned long)e);
            WSASetLastError((int)e);
        }
        n = InterlockedIncrement(&g_tx_count);
        if (n == 5 || n == 20 || n == 60)
            rlog("на цель отправлено пакетов: %ld, ответов от неё принято: %ld", (long)n, (long)g_rx_hits);
        return r;
    }
    return g_sendto(s, buf, len, flags, to, tolen);
}

static int WSAAPI hook_recvfrom(SOCKET s, char *buf, int len, int flags, struct sockaddr *from, int *fromlen)
{
    int r = g_recvfrom(s, buf, len, flags, from, fromlen);
    if (r != SOCKET_ERROR && g_have_last && from && fromlen) {
        Addr4 a, orig, t;
        int kind = get_v4(from, *fromlen, &a), hit;
        if (kind) {
            EnterCriticalSection(&g_cs);
            orig = g_last_orig;
            LeaveCriticalSection(&g_cs);
            t = target_for(&orig);
            hit = same(&a, &t) && !same(&a, &orig);
            if (hit) InterlockedIncrement(&g_rx_hits);
            if (!is_special(a.ip) && g_rx_logged < 20) {      /* диагностика: первые принятые пакеты с любого адреса */
                char sr[32];
                InterlockedIncrement(&g_rx_logged);
                rlog("UDP recvfrom <- %s (%d байт, первый байт 0x%02X)%s", fmt_addr(&a, sr, sizeof(sr)), r,
                     r > 0 ? (unsigned)(unsigned char)buf[0] : 0u, hit ? " (это ответ цели)" : (a.ip == g_ip_n ? " — тот же IP, но порт не совпал с целью" : ""));
            }
            if (hit) {
                put_v4(from, kind, &orig);      /* RakNet должен видеть ответ от того адреса, куда он слал */
                if (InterlockedExchange(&g_reply_logged, 1) == 0) {
                    char sa[32], so[32];
                    rlog("первый ответ от %s получен (для игры подставлен %s) — сервер отвечает",
                         fmt_addr(&a, sa, sizeof(sa)), fmt_addr(&orig, so, sizeof(so)));
                }
            }
        }
    }
    return r;
}

static int WSAAPI hook_connect(SOCKET s, const struct sockaddr *name, int namelen)
{
    Addr4 a, t;
    int kind = 0, redirect = 0;

    if (g_on && (kind = get_v4(name, namelen, &a)) != 0 && !is_special(a.ip)) {
        char sa[32], st[32];
        t = a; t.ip = g_ip_n;                  /* TCP: меняем только IP, порт остаётся прежним */
        redirect = g_tcp_mode != 0 && (g_tcp_mode < 0 || (int)ntohs(a.port) == g_tcp_mode) && !same(&a, &t);
        EnterCriticalSection(&g_cs);
        if (seen_first(g_seen_tcp, &g_nseen_tcp, &a))
            rlog("TCP connect -> %s%s", fmt_addr(&a, sa, sizeof(sa)), redirect ? "" : " (не трогаю)");
        LeaveCriticalSection(&g_cs);
        if (redirect) rlog("TCP connect %s -> %s", fmt_addr(&a, sa, sizeof(sa)), fmt_addr(&t, st, sizeof(st)));
    }

    if (redirect) {
        struct sockaddr_storage ss;
        int sl = namelen < (int)sizeof(ss) ? namelen : (int)sizeof(ss);
        memset(&ss, 0, sizeof(ss));
        memcpy(&ss, name, (size_t)sl);
        put_v4((struct sockaddr *)&ss, kind, &t);
        return g_connect(s, (const struct sockaddr *)&ss, sl);
    }
    return g_connect(s, name, namelen);
}

/* ── конфиг ── */
static void load_config(void)
{
    wchar_t dir[MAX_PATH], path[MAX_PATH + 40];
    HANDLE h; char buf[1024]; DWORD got = 0; char *line, *next;
    IN_ADDR ia;

    exe_dir(dir, MAX_PATH);

    _snwprintf(path, MAX_PATH + 40, L"%ls\\connect_redirect_off.txt", dir); path[MAX_PATH + 39] = 0;
    if (GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES) InterlockedExchange(&g_on, 0);

    _snwprintf(path, MAX_PATH + 40, L"%ls\\connect_redirect.txt", dir); path[MAX_PATH + 39] = 0;
    h = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h != INVALID_HANDLE_VALUE) {
        if (!ReadFile(h, buf, sizeof(buf) - 1, &got, NULL)) got = 0;
        CloseHandle(h);
        buf[got] = 0;
        line = buf;
        if ((unsigned char)line[0] == 0xEF && (unsigned char)line[1] == 0xBB && (unsigned char)line[2] == 0xBF) line += 3;
        for (; line && *line; line = next) {
            char *end;
            next = strpbrk(line, "\r\n");
            if (next) *next++ = 0;
            while (*line == ' ' || *line == '\t') line++;
            end = line + strlen(line);
            while (end > line && (end[-1] == ' ' || end[-1] == '\t')) *--end = 0;
            if (!*line || *line == '#') continue;

            if (_strnicmp(line, "udp=", 4) == 0) {
                if (_strnicmp(line + 4, "off", 3) == 0) g_udp_mode = 0;
                else if (_strnicmp(line + 4, "all", 3) == 0) g_udp_mode = 2;
                else g_udp_mode = 1;
            } else if (_strnicmp(line, "tcp=", 4) == 0) {
                if (_strnicmp(line + 4, "on", 2) == 0) g_tcp_mode = -1;
                else if (line[4] >= '0' && line[4] <= '9') g_tcp_mode = atoi(line + 4);
                else g_tcp_mode = 0;
            } else {
                char *colon = strchr(line, ':');
                if (colon) { *colon = 0; g_port = atoi(colon + 1); }
                strncpy(g_ip_str, line, sizeof(g_ip_str) - 1);
                g_ip_str[sizeof(g_ip_str) - 1] = 0;
            }
        }
    }

    if (InetPtonA(AF_INET, g_ip_str, &ia) != 1) {
        rlog("в connect_redirect.txt неверный IP «%s» — беру 195.18.27.226:2963", g_ip_str);
        strcpy(g_ip_str, "195.18.27.226");
        g_port = 2963;
        InetPtonA(AF_INET, g_ip_str, &ia);
    }
    g_ip_n = ia.s_addr;
    if (g_port < 0 || g_port > 65535) g_port = 2963;
}

/* ── патч IAT exe: записи WS2_32.dll по ординалу ИЛИ по имени ── */
static int patch_ws2_import(const char *name, WORD ord, void *hook)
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
            IMAGE_THUNK_DATA64 *oft, *ft;
            if (_stricmp((const char *)(mod + imp->Name), "WS2_32.dll") != 0) continue;
            oft = (IMAGE_THUNK_DATA64 *)(mod + (imp->OriginalFirstThunk ? imp->OriginalFirstThunk : imp->FirstThunk));
            ft  = (IMAGE_THUNK_DATA64 *)(mod + imp->FirstThunk);
            for (; oft->u1.AddressOfData; oft++, ft++) {
                int match;
                if (IMAGE_SNAP_BY_ORDINAL64(oft->u1.Ordinal)) {
                    match = IMAGE_ORDINAL64(oft->u1.Ordinal) == ord;
                } else {
                    IMAGE_IMPORT_BY_NAME *ibn = (IMAGE_IMPORT_BY_NAME *)(mod + oft->u1.AddressOfData);
                    match = strcmp((const char *)ibn->Name, name) == 0;
                }
                if (match) {
                    DWORD old = 0;
                    if (VirtualProtect(&ft->u1.Function, sizeof(ft->u1.Function), PAGE_READWRITE, &old)) {
                        ft->u1.Function = (ULONGLONG)(uintptr_t)hook;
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
    static volatile LONG once = 0;
    HMODULE ws;
    int nc, ns, nr;

    if (InterlockedExchange(&once, 1)) return 0;
    InitializeCriticalSection(&g_cs);
    load_config();
    rlog("=== старт: цель %s:%d, udp=%s, tcp=%s, редирект %s ===", g_ip_str, g_port,
         g_udp_mode == 0 ? "off" : g_udp_mode == 2 ? "all" : "auto",
         g_tcp_mode == 0 ? "off" : g_tcp_mode < 0 ? "on" : "порт из конфига",
         g_on ? "включён" : "ВЫКЛЮЧЕН (есть connect_redirect_off.txt)");

    ws = GetModuleHandleW(L"ws2_32.dll");
    if (!ws) ws = LoadLibraryW(L"ws2_32.dll");
    if (ws) {
        g_connect  = (connect_t)(uintptr_t)GetProcAddress(ws, "connect");
        g_sendto   = (sendto_t)(uintptr_t)GetProcAddress(ws, "sendto");
        g_recvfrom = (recvfrom_t)(uintptr_t)GetProcAddress(ws, "recvfrom");
    }
    if (!g_connect || !g_sendto || !g_recvfrom) {
        rlog("не удалось получить connect/sendto/recvfrom из ws2_32.dll — хуки не ставлю");
        return 0;
    }

    /* ординалы WS2_32 неизменны со времён Winsock 1.1: connect #4, recvfrom #17, sendto #20 */
    nc = patch_ws2_import("connect",  4,  (void *)&hook_connect);
    ns = patch_ws2_import("sendto",   20, (void *)&hook_sendto);
    nr = patch_ws2_import("recvfrom", 17, (void *)&hook_recvfrom);
    rlog("IAT пропатчен: connect=%d, sendto=%d, recvfrom=%d", nc, ns, nr);
    if (!ns || !nr)
        rlog("sendto/recvfrom не найдены в IAT — UDP-редирект работать не будет");
    return nc + ns + nr;
}

BOOL APIENTRY DllMain(HMODULE h, DWORD reason, LPVOID reserved)
{
    (void)reserved;
    if (reason == DLL_PROCESS_ATTACH) DisableThreadLibraryCalls(h);
    return TRUE;
}
