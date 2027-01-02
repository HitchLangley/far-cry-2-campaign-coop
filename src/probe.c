/*
 * fc2-coop-probe: a dinput8.dll proxy for TEST COPIES of Far Cry 2 (Steam 1.03, Dunia engine).
 * Logs network, file and exit calls of Dunia.dll, runs Lua 4.0 and native commands inside the
 * game, finds the player's Havok body and exchanges its position between two copies over its own
 * UDP socket (research prototype; see README.md). MIT licence, see LICENSE.
 * Addresses (RVAs) below are for Dunia.dll SHA-256 6353936a...2765 only.
 */
#include <stddef.h>
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdarg.h>
#include <math.h>
#include <tlhelp32.h>

static FILE *g_log;
static CRITICAL_SECTION g_cs;
static HMODULE g_self;

static void logf_(const char *fmt, ...)
{
    va_list ap;
    if (!g_log) return;
    EnterCriticalSection(&g_cs);
    fprintf(g_log, "[%8lu T%04lu] ", GetTickCount(), GetCurrentThreadId());
    va_start(ap, fmt);
    vfprintf(g_log, fmt, ap);
    va_end(ap);
    fputc('\n', g_log);
    fflush(g_log);
    LeaveCriticalSection(&g_cs);
}

static void addr_str(const struct sockaddr *a, char *out, size_t n)
{
    if (a && a->sa_family == AF_INET) {
        const struct sockaddr_in *s = (const struct sockaddr_in *)a;
        snprintf(out, n, "%s:%u", inet_ntoa(s->sin_addr), ntohs(s->sin_port));
    } else {
        snprintf(out, n, "af%d", a ? a->sa_family : -1);
    }
}

static void hex_str(const char *b, int len, char *out, size_t n)
{
    int i, m = len < 16 ? len : 16;
    size_t o = 0;
    for (i = 0; i < m && o + 3 < n; i++) o += snprintf(out + o, n - o, "%02x", (unsigned char)b[i]);
    out[o] = 0;
}

#ifndef GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
#define GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT 2
#define GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS 4
#endif
WINBASEAPI BOOL WINAPI GetModuleHandleExA(DWORD, LPCSTR, HMODULE *);
static const char *caller_str(void *a, char *out, size_t n)
{
    HMODULE m = NULL;
    char path[MAX_PATH];
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)a, &m)
        && GetModuleFileNameA(m, path, MAX_PATH)) {
        char *s = strrchr(path, '\\');
        snprintf(out, n, "%s+0x%lx", s ? s + 1 : path, (unsigned long)((BYTE *)a - (BYTE *)m));
    } else {
        snprintf(out, n, "%p", a);
    }
    return out;
}
#define CALLER(buf) caller_str(__builtin_return_address(0), buf, sizeof buf)

/* originals */
static int (WINAPI *o_WSASendTo)(SOCKET, LPWSABUF, DWORD, LPDWORD, DWORD, const struct sockaddr *, int, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static int (WINAPI *o_WSARecvFrom)(SOCKET, LPWSABUF, DWORD, LPDWORD, LPDWORD, struct sockaddr *, LPINT, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
static int (WINAPI *o_getaddrinfo)(const char *, const char *, const void *, void **);
static struct hostent *(WINAPI *o_gethostbyname)(const char *);
static int (WINAPI *o_sendto)(SOCKET, const char *, int, int, const struct sockaddr *, int);
static int (WINAPI *o_recvfrom)(SOCKET, char *, int, int, struct sockaddr *, int *);
static int (WINAPI *o_bind)(SOCKET, const struct sockaddr *, int);
static int (WINAPI *o_connect)(SOCKET, const struct sockaddr *, int);
static VOID (WINAPI *o_ExitProcess)(UINT);
static VOID (WINAPI *o_PostQuitMessage)(int);

/* lanfwd: copies of our broadcasts also go to this address (two copies on different interfaces can find each
 * other's LAN matches); 0 = off */
static unsigned long g_lanfwd;
static int WINAPI h_sendto(SOCKET s, const char *b, int l, int f, const struct sockaddr *to, int tl)
{
    char a[40], h[40];
    int r = o_sendto(s, b, l, f, to, tl); DWORD le = GetLastError(); /* our logging must not change the caller's error code (WSAEWOULDBLOCK) */
    static unsigned n, fw;
    if (g_lanfwd && to && to->sa_family == AF_INET && (((const struct sockaddr_in *)to)->sin_addr.s_addr | 0x00FFFFFFu) == 0xFFFFFFFFu) {
        struct sockaddr_in d = *(const struct sockaddr_in *)to;
        d.sin_addr.s_addr = g_lanfwd;
        o_sendto(s, b, l, f, (struct sockaddr *)&d, sizeof d);
        if (++fw <= 20) logf_("lanfwd: broadcast to port %u (len %d) copied to %s", ntohs(d.sin_port), l, inet_ntoa(d.sin_addr));
    }
    /* the game's own traffic (MP sessions) is busy: log the first 40 packets, then every 500th */
    if (++n <= 40 || n % 500 == 0) {
        addr_str(to, a, sizeof a); hex_str(b, l, h, sizeof h);
        logf_("sendto #%u s=%u -> %s len=%d ret=%d data=%s", n, (unsigned)s, a, l, r, h);
    }
    SetLastError(le);
    return r;
}
static int WINAPI h_recvfrom(SOCKET s, char *b, int l, int f, struct sockaddr *from, int *fl)
{
    int r = o_recvfrom(s, b, l, f, from, fl); DWORD le = GetLastError(); /* our logging must not change the caller's error code (WSAEWOULDBLOCK) */
    static unsigned n;
    if (r > 0 && (++n <= 40 || n % 500 == 0)) {
        char a[40], h[40];
        addr_str(from, a, sizeof a); hex_str(b, r, h, sizeof h);
        logf_("recvfrom #%u s=%u <- %s len=%d data=%s", n, (unsigned)s, a, r, h);
    }
    SetLastError(le);
    return r;
}
static int WINAPI h_WSASendTo(SOCKET s, LPWSABUF b, DWORD c, LPDWORD sent, DWORD f, const struct sockaddr *to, int tl, LPWSAOVERLAPPED o, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr)
{
    char a[40], h[40] = "", cs[96];
    int r = o_WSASendTo(s, b, c, sent, f, to, tl, o, cr); DWORD le = GetLastError(); /* our logging must not change the caller's error code (WSAEWOULDBLOCK) */
    addr_str(to, a, sizeof a);
    if (c) hex_str(b[0].buf, (int)b[0].len, h, sizeof h);
    logf_("WSASendTo s=%u -> %s len=%lu ret=%d data=%s from %s", (unsigned)s, a, c ? b[0].len : 0, r, h, CALLER(cs));
    SetLastError(le);
    return r;
}
static int WINAPI h_WSARecvFrom(SOCKET s, LPWSABUF b, DWORD c, LPDWORD got, LPDWORD f, struct sockaddr *from, LPINT fl, LPWSAOVERLAPPED o, LPWSAOVERLAPPED_COMPLETION_ROUTINE cr)
{
    int r = o_WSARecvFrom(s, b, c, got, f, from, fl, o, cr); DWORD le = GetLastError(); /* our logging must not change the caller's error code (WSAEWOULDBLOCK) */
    if (r == 0 && got && *got) {
        char a[40], h[40];
        addr_str(from, a, sizeof a); hex_str(b[0].buf, (int)*got, h, sizeof h);
        logf_("WSARecvFrom s=%u <- %s len=%lu data=%s", (unsigned)s, a, *got, h);
    }
    SetLastError(le);
    return r;
}
static int WINAPI h_getaddrinfo(const char *n, const char *sv, const void *hints, void **res)
{
    char cs[96];
    int r = o_getaddrinfo(n, sv, hints, res); DWORD le = GetLastError(); /* our logging must not change the caller's error code (WSAEWOULDBLOCK) */
    logf_("getaddrinfo(%s, %s) ret=%d from %s", n ? n : "(null)", sv ? sv : "(null)", r, CALLER(cs));
    SetLastError(le);
    return r;
}
static struct hostent *WINAPI h_gethostbyname(const char *n)
{
    char cs[96];
    struct hostent *r = o_gethostbyname(n); DWORD le = GetLastError(); /* our logging must not change the caller's error code (WSAEWOULDBLOCK) */
    logf_("gethostbyname(%s) ret=%s from %s", n ? n : "(null)", r ? "ok" : "null", CALLER(cs));
    SetLastError(le);
    return r;
}
static int WINAPI h_bind(SOCKET s, const struct sockaddr *n, int l)
{
    char a[40];
    int r = o_bind(s, n, l); DWORD le = GetLastError(); /* our logging must not change the caller's error code (WSAEWOULDBLOCK) */
    addr_str(n, a, sizeof a);
    logf_("bind s=%u %s ret=%d", (unsigned)s, a, r);
    SetLastError(le);
    return r;
}
static int WINAPI h_connect(SOCKET s, const struct sockaddr *n, int l)
{
    char a[40], cs[96];
    int r = o_connect(s, n, l); DWORD le = GetLastError(); /* our logging must not change the caller's error code (WSAEWOULDBLOCK) */
    addr_str(n, a, sizeof a);
    logf_("connect s=%u %s ret=%d from %s", (unsigned)s, a, r, CALLER(cs));
    SetLastError(le);
    return r;
}
static VOID WINAPI h_ExitProcess(UINT c)
{
    logf_("ExitProcess(%u) caller=%p", c, __builtin_return_address(0));
    o_ExitProcess(c);
}
/* set once the game asks to quit: the per-frame work (sync, avatar, NPC puppets) stops, as the world is torn down
 * while message pumping goes on (a read of freed memory through D+23ba22 on PC2 right after the quit) */
static volatile int g_quitting;
static void bye_send(void);
#define AV_SILENT_MS 15000         /* the avatar leaves after this long without packets (see BYE1); 5 s re-spawned it on
                                    * two PCs, where the host's packets paused for ~5 s every ~10 s */
static volatile int g_peer_bye;    /* the peer said it is leaving, at g_bye_at */
static DWORD g_bye_at;
static char g_peer_nick[64];      /* the other player's Steam name (NAM1) */
static int g_peer_named;
static VOID WINAPI h_PostQuitMessage(int c)
{
    g_quitting = 1;
    bye_send();
    logf_("PostQuitMessage(%d) caller=%p: per-frame work stopped", c, __builtin_return_address(0));
    o_PostQuitMessage(c);
}
/* ---- on-screen notices ("Игрок <Steam name> подключается") ----
 * Shown the way the game shows "QUICK_SAVING" in the top left (FUN_1071b590 area): the message widget is
 * FUN_104ce530(manager [0x11644d74], 1); its vf+0x4C(text, duration [0x10F48190]) shows a UTF-16 text, which the game
 * gets from its string table (FUN_104d1e40(&category, &key, [0x10F9B554]), RET 0xC, -> FUN_104d1d90 returns the wide
 * string). Our own text goes in instead. Works in the DX9 and DX10 renderers alike (a Direct3D 9 overlay never saw a frame: the game ran DX10).
 * Called on the main thread (net tick); the text buffer stays alive until the next notice. */
static BYTE *g_base;
static wchar_t g_ov_text[2][160];
static volatile LONG g_ov_pending;
static int g_ov_slot;
static void notice_w(const wchar_t *text)
{
    lstrcpynW(g_ov_text[g_ov_slot ^ 1], text, 160);
    g_ov_slot ^= 1;
    InterlockedExchange(&g_ov_pending, 1);
}
/* "Игрок <name> <what>" with a UTF-8 name */
static void notice_player(const char *name_utf8, const wchar_t *what)
{
    wchar_t n[64], t[160];
    if (!MultiByteToWideChar(CP_UTF8, 0, name_utf8, -1, n, 64)) lstrcpyW(n, L"?");
    n[63] = 0;
    _snwprintf(t, 159, L"Игрок %ls %ls", n, what);
    t[159] = 0;
    notice_w(t);
}
/* Back to the main menu: the console command quitToMainMenu (registered in FUN_1065a9c0, handler FUN_10658a20) is
 * just vf+0x20 of the game object at [0x10FDE158]. Main thread only. */
static void quit_to_menu(const char *why)
{
    void *g = g_base ? *(void **)(g_base + 0xFDE158) : NULL;
    logf_("menu: leaving for the main menu (%s)%s", why, g ? "" : " - no game object");
    if (g) ((void (__attribute__((thiscall)) *)(void *))(*(void ***)g)[0x20 / 4])(g);
}
static void notice_tick(void)
{
    typedef void *(__attribute__((thiscall)) *getw_t)(void *mgr, int which);
    typedef void (__attribute__((thiscall)) *show_t)(void *w, const wchar_t *text, float seconds);
    void *mgr, *w;
    if (!g_ov_pending || !g_base) return;
    mgr = *(void **)(g_base + 0x1644D74);
    if (!mgr) return;   /* not in the world yet: keep it pending */
    InterlockedExchange(&g_ov_pending, 0);
    w = ((getw_t)(g_base + 0x4CE530))(mgr, 1);
    if (!w) { logf_("notice: no message widget"); return; }
    ((show_t)(*(void ***)w)[0x4C / 4])(w, g_ov_text[g_ov_slot], *(float *)(g_base + 0xF48190));
    {
        char u8[480];
        WideCharToMultiByte(CP_UTF8, 0, g_ov_text[g_ov_slot], -1, u8, sizeof u8, NULL, NULL);
        logf_("notice shown: %s", u8);
    }
}

static BOOL (WINAPI *o_PeekMessageA)(LPMSG, HWND, UINT, UINT, UINT);
static BOOL (WINAPI *o_PeekMessageW)(LPMSG, HWND, UINT, UINT, UINT);
static BOOL WINAPI h_PeekMessageA(LPMSG, HWND, UINT, UINT, UINT);
static BOOL WINAPI h_PeekMessageW(LPMSG, HWND, UINT, UINT, UINT);

static HANDLE (WINAPI *o_CreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
static HANDLE (WINAPI *o_CreateFileW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
static HANDLE WINAPI h_CreateFileA(LPCSTR n, DWORD a, DWORD sh, LPSECURITY_ATTRIBUTES sa, DWORD cd, DWORD fl, HANDLE t)
{
    HANDLE h = o_CreateFileA(n, a, sh, sa, cd, fl, t); DWORD le = GetLastError(); /* our logging must not change the caller's error code (WSAEWOULDBLOCK) */
    if (n && (strstr(n, "av") || strstr(n, "Saved") || strstr(n, "Documents") || strstr(n, "Profile"))) logf_("CreateFileA %s acc=%lx disp=%lu -> %s", n, a, cd, h == INVALID_HANDLE_VALUE ? "FAIL" : "ok");
    SetLastError(le);
    return h;
}
static DWORD g_sav_tick;   /* when the game first opened a save (coop_auto.txt runs a few seconds later) */
static wchar_t g_sav_last[MAX_PATH];   /* the save the game read last, and how many it has read: a load */
static volatile LONG g_sav_loads;
static BYTE *g_base;
static int safe_read(const void *addr, void *buf, size_t n);
static HANDLE WINAPI h_CreateFileW(LPCWSTR n, DWORD a, DWORD sh, LPSECURITY_ATTRIBUTES sa, DWORD cd, DWORD fl, HANDLE t)
{
    HANDLE h = o_CreateFileW(n, a, sh, sa, cd, fl, t); DWORD le = GetLastError(); /* our logging must not change the caller's error code (WSAEWOULDBLOCK) */
    if (n && (wcsstr(n, L"av") || wcsstr(n, L"Saved") || wcsstr(n, L"Documents") || wcsstr(n, L"Profile"))) logf_("CreateFileW %ls acc=%lx disp=%lu -> %s", n, a, cd, h == INVALID_HANDLE_VALUE ? "FAIL" : "ok");
    if (n && !g_sav_tick && wcsstr(n, L".sav") && h != INVALID_HANDLE_VALUE) g_sav_tick = GetTickCount() | 1;
    if (n && wcsstr(n, L".sav") && h != INVALID_HANDLE_VALUE && !(a & (GENERIC_WRITE | FILE_WRITE_DATA)) && wcslen(n) < MAX_PATH) {
        wcscpy(g_sav_last, n);
        InterlockedIncrement(&g_sav_loads);
    }
    if (n && g_base && wcsstr(n, L".sav")) {
        /* who reads or writes a save: return addresses into Dunia.dll on the stack (to find the engine's save/load) */
        DWORD *sp = (DWORD *)__builtin_frame_address(0), v;
        char line[1000];
        int k, c = 0, o = snprintf(line, sizeof line, "  .sav %s stack (thread %lu):", (a & (GENERIC_WRITE | FILE_WRITE_DATA)) ? "write" : "read", GetCurrentThreadId());
        for (k = 0; k < 8192 && c < 64 && o < (int)sizeof line - 16; k++) {
            if (!safe_read(sp + k, &v, 4)) break;
            if (v >= (DWORD)(ULONG_PTR)g_base + 0x1000 && v < (DWORD)(ULONG_PTR)g_base + 0x1000000) { o += snprintf(line + o, sizeof line - o, " D+%lx", v - (DWORD)(ULONG_PTR)g_base); c++; }
        }
        logf_("%s", line);
    }
    SetLastError(le);
    return h;
}

/* the game's startup HeapCreate (128 MB committed, sound init FUN_10d16530) failed in a second copy: log failures */
static HANDLE (WINAPI *o_HeapCreate)(DWORD, SIZE_T, SIZE_T);
static HANDLE WINAPI h_HeapCreate(DWORD o, SIZE_T i, SIZE_T m)
{
    HANDLE h = o_HeapCreate(o, i, m); DWORD le = GetLastError();
    if (!h) {
        MEMORY_BASIC_INFORMATION mbi;
        BYTE *p = NULL;
        SIZE_T best = 0, fr = 0;
        while (VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi) {
            if (mbi.State == MEM_FREE) { fr += mbi.RegionSize; if (mbi.RegionSize > best) best = mbi.RegionSize; }
            p = (BYTE *)mbi.BaseAddress + mbi.RegionSize;
            if ((ULONG_PTR)p < (ULONG_PTR)mbi.BaseAddress) break;
        }
        logf_("HeapCreate(%lx, %lu MB, %lu MB) FAILED, error %lu; free address space %lu MB, largest free block %lu MB", o, (unsigned long)(i >> 20),
              (unsigned long)(m >> 20), le, (unsigned long)(fr >> 20), (unsigned long)(best >> 20));
        /* what holds the address space: allocations of 8 MB and more, by type and owner */
        p = NULL;
        while (VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi) {
            BYTE *ab = (BYTE *)mbi.AllocationBase, *q = ab;
            SIZE_T tot = 0;
            MEMORY_BASIC_INFORMATION m2;
            if (mbi.State != MEM_FREE && ab == mbi.BaseAddress) {
                while (VirtualQuery(q, &m2, sizeof m2) == sizeof m2 && m2.AllocationBase == ab) { tot += m2.RegionSize; q = (BYTE *)m2.BaseAddress + m2.RegionSize; }
                if (tot >= (8u << 20)) {
                    char fn[MAX_PATH] = "";
                    HMODULE hm = NULL;
                    if (mbi.Type == MEM_IMAGE && GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)ab, &hm))
                        GetModuleFileNameA(hm, fn, sizeof fn);
                    logf_("  %p %4lu MB %s%s %s", ab, (unsigned long)(tot >> 20), mbi.Type == MEM_IMAGE ? "image" : mbi.Type == MEM_MAPPED ? "mapped" : "private",
                          mbi.State == MEM_RESERVE ? " (reserved)" : "", fn);
                }
            }
            p = (BYTE *)mbi.BaseAddress + mbi.RegionSize;
            if ((ULONG_PTR)p < (ULONG_PTR)mbi.BaseAddress) break;
        }
    }
    SetLastError(le);
    return h;
}

typedef struct { const char *dll, *name; void **orig; void *hook; } Target;
static Target g_targets[] = {
    { "ws2_32.dll", "sendto", (void **)&o_sendto, h_sendto },
    { "ws2_32.dll", "recvfrom", (void **)&o_recvfrom, h_recvfrom },
    { "ws2_32.dll", "bind", (void **)&o_bind, h_bind },
    { "ws2_32.dll", "connect", (void **)&o_connect, h_connect },
    { "ws2_32.dll", "WSASendTo", (void **)&o_WSASendTo, h_WSASendTo },
    { "ws2_32.dll", "WSARecvFrom", (void **)&o_WSARecvFrom, h_WSARecvFrom },
    { "ws2_32.dll", "getaddrinfo", (void **)&o_getaddrinfo, h_getaddrinfo },
    { "ws2_32.dll", "gethostbyname", (void **)&o_gethostbyname, h_gethostbyname },
    { "user32.dll", "PeekMessageA", (void **)&o_PeekMessageA, h_PeekMessageA },
    { "user32.dll", "PeekMessageW", (void **)&o_PeekMessageW, h_PeekMessageW },
    { "kernel32.dll", "CreateFileA", (void **)&o_CreateFileA, h_CreateFileA },
    { "kernel32.dll", "CreateFileW", (void **)&o_CreateFileW, h_CreateFileW },
    { "kernel32.dll", "ExitProcess", (void **)&o_ExitProcess, h_ExitProcess },
    { "user32.dll", "PostQuitMessage", (void **)&o_PostQuitMessage, h_PostQuitMessage },
    { "kernel32.dll", "HeapCreate", (void **)&o_HeapCreate, h_HeapCreate },
};
#define NT (sizeof g_targets / sizeof g_targets[0])

static int g_npc_role;            /* npcsync: 1 host, 2 join (declared here for coop_flags.txt) */
static int g_noautodraw;          /* coop_flags.txt "noautodraw": leave our player's inventory bAutoDraw as loaded */
static int g_vehsync;              /* vehsync 0|1 (defined with the vehicle sync) */
static int g_doorsync;              /* doorsync 0|1 (defined with the doors) */
static int g_nresync;               /* nresync 0|1 (defined with the NPC reactions) */
static int g_mslog;                 /* mslog 0|1 (defined with the anim vars) */
static int g_nmssync;               /* nmssync 0|1 (defined with the NPC move states) */
static unsigned g_nms_tx, g_nms_rx, g_nms_set;
static volatile LONG g_ms_skips;
static int g_nmslayers;
static int g_npcface;
static void wbp_start(int n);
static volatile LONG g_wbp_hits;
static LONG g_wbp_read, g_wbp_max;
static void wbp_set(DWORD addr);
static int g_npcflag;
static void wbp_tick(void);
static int g_npcsigdrop = 1;         /* npcsigdrop 0|1 */
static unsigned g_npcsigdropped;
static void *g_np_drv[64];
static int g_npcz = 1;              /* npcz 0|1: puppet height pulled to the host's */
static DWORD g_npcz_log;
static unsigned g_npcz_snaps;
static DWORD g_npcz_t[64];
static int g_mountprof, g_mountstate;
static unsigned g_ndp_tx, g_ndp_rx, g_ndp_add, g_ndp_del;
static int g_nsgsync;               /* nsgsync 0|1 (defined with the NPC behaviour signals) */
static int g_plyfind;                /* plyfind 1: the player lookup answers a fake player for the avatar */
static int g_plylog;                 /* plylog 1: plycallers every 2 s */
static void ply_add(void);
static void ply_del(const char *why);
static void ply_install(void);
static void ply_callers(void);
static void ply_show(void);
static int g_siglog, g_sigsync = 1; /* siglog 0|1|2|3, sigsync 0 off | 1 allow list | 2 all but denied (RE) */
static unsigned g_sig_deny[32], g_sig_allow[32] = {
    0x328D8D10u, 0x9D3BCA58u,      /* throw_grenade, throw_player: the avatar throws (its weapon sync gives empty hands) */
    0x33111508u, 0xC4A5E460u, 0x9F347422u,  /* open_door, open_door_to / out_of_weaponsafe: the door moves only with its
                                             * user's animation, so the avatar plays it (DOR1 gives it the door first) */
    /* reload_now, reload_now_singlebullet, _cycle, _end, reload_abort: lost with the allow list (84e38d1), the avatar never
     * reloaded. Only these: "reload" itself asks for a reload of the avatar's own magazine */
    0xAF41179Bu, 0x3F456FDFu, 0x414979CBu, 0x4B4399E4u, 0x78D1783Du,
    0x7C95F3D8u,                   /* take_malaria_pill */
    0x7C18F540u,                   /* apply_syringe (its clip: keep_packages) */
    0xDDEB2BBFu,                   /* heal_now: wound healing at low health, on one knee */
    0x34860AD4u,                   /* start_malaria_major_attack: the avatar falls to its knees (mal_avatar_tick) */
};
static int g_sig_ndeny, g_sig_nallow = 14;
static void door_target_send(void);
/* malcut <end ms, 0 = whole clip> <force> <from s> <pills>: the avatar's healing, see mal_avatar_tick */
static unsigned g_mal_cut = 6000;
static float g_mal_seek = 0.3f;
static int g_mal_pills = 2;
static int g_mal_force = 1;
static int g_keeppkg;
static int sig_listed(const unsigned *l, int n, unsigned h);
static int patch_iat(HMODULE m)
{
    BYTE *base = (BYTE *)m;
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)(base + dd->VirtualAddress);
    void *want[NT];
    size_t i;
    int patched = 0;
    char flags[128] = "";
    {
        /* coop_flags.txt next to the probe: "nopeek" leaves PeekMessage alone, "nonet" the winsock functions,
         * "nofile" CreateFile (for bisecting side effects such as broken text input in the MP menus) */
        char fp[MAX_PATH], *s;
        FILE *f;
        GetModuleFileNameA(g_self, fp, MAX_PATH);
        if ((s = strrchr(fp, '\\'))) strcpy(s + 1, "coop_flags.txt");
        if ((f = fopen(fp, "rb"))) { size_t n = fread(flags, 1, sizeof flags - 1, f); flags[n] = 0; fclose(f); logf_("probe flags: %s", flags); }
        /* "npchost" / "npcjoin": the NPC sync role from the start, so a joiner's NPCs never get to act on their own
         * while the world loads and the session connects (they started idle actions the host never saw) */
        if (strstr(flags, "npchost")) g_npc_role = 1;
        if (strstr(flags, "npcjoin")) g_npc_role = 2;
        if (strstr(flags, "noautodraw")) g_noautodraw = 1;
    }
    for (i = 0; i < NT; i++) {
        HMODULE h = GetModuleHandleA(g_targets[i].dll);
        int skip = (strstr(flags, "nopeek") && strstr(g_targets[i].name, "PeekMessage")) ||
                   (strstr(flags, "nonet") && !strcmp(g_targets[i].dll, "ws2_32.dll")) ||
                   (strstr(flags, "nofile") && strstr(g_targets[i].name, "CreateFile"));
        if (!h) h = LoadLibraryA(g_targets[i].dll);
        want[i] = (h && !skip) ? (void *)GetProcAddress(h, g_targets[i].name) : NULL;
        *g_targets[i].orig = h ? (void *)GetProcAddress(h, g_targets[i].name) : NULL;
    }
    for (; d->Name; d++) {
        void **t = (void **)(base + d->FirstThunk);
        for (; *t; t++) {
            for (i = 0; i < NT; i++) {
                if (want[i] && *t == want[i]) {
                    DWORD old;
                    VirtualProtect(t, sizeof(void *), PAGE_READWRITE, &old);
                    *t = g_targets[i].hook;
                    VirtualProtect(t, sizeof(void *), old, &old);
                    logf_("hooked %s via IAT of %s", g_targets[i].name, (char *)(base + d->Name));
                    patched++;
                }
            }
        }
    }
    return patched;
}

/* ---- Lua 4.0 access (Dunia.dll, RVAs from the Steam v1.03 build) ---- */
#define RVA_GETTOP    0x2aa9c0
#define RVA_SETTOP    0x2aa9e0
#define RVA_DOBUFFER  0x2ab600
#define RVA_CHECKLSTR 0x2d24b0
#define RVA_ALERT     0x2c3500
#define RVA_GETGLOBAL 0x2aaf90

static BYTE *g_base;
static int (__cdecl *o_gettop)(void *);
static int (__cdecl *lua_settop_)(void *, int);
static int (__cdecl *lua_dobuffer_)(void *, const char *, size_t, const char *);
static const char *(__cdecl *lua_checklstr_)(void *, int, size_t *);
static void (__cdecl *lua_getglobal_)(void *, const char *);

#define MAXL 8
static struct { void *L; unsigned long thread; unsigned long hits; } g_states[MAXL];
static int g_nstates;
static char g_cmdpath[MAX_PATH];
static volatile LONG g_busy;
static DWORD g_lastpoll;

static void *make_detour(BYTE *target, int stolen, void *hook, int keep_original)
{
    DWORD old;
    BYTE *tramp = NULL;
    if (keep_original) {
        tramp = (BYTE *)VirtualAlloc(NULL, 32, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        memcpy(tramp, target, stolen);
        tramp[stolen] = 0xE9;
        *(DWORD *)(tramp + stolen + 1) = (DWORD)(target + stolen) - (DWORD)(tramp + stolen + 5);
    }
    VirtualProtect(target, 8, PAGE_EXECUTE_READWRITE, &old);
    target[0] = 0xE9;
    *(DWORD *)(target + 1) = (DWORD)hook - (DWORD)(target + 5);
    VirtualProtect(target, 8, old, &old);
    FlushInstructionCache(GetCurrentProcess(), target, 8);
    return tramp;
}

static int __cdecl h_alert(void *L)
{
    const char *s = lua_checklstr_(L, 1, NULL);
    logf_("LUA: %s", s ? s : "(nil)");
    return 0;
}

static void run_cmd(void *L)
{
    FILE *f = fopen(g_cmdpath, "rb");
    long n;
    char *buf;
    int top, st;
    if (!f) return;
    fseek(f, 0, SEEK_END); n = ftell(f); fseek(f, 0, SEEK_SET);
    buf = (char *)malloc(n + 1);
    if (fread(buf, 1, n, f) != (size_t)n) n = 0;
    fclose(f);
    buf[n] = 0;
    remove(g_cmdpath);
    top = o_gettop(L);
    lua_dobuffer_(L, "__out = ''", 10, "coop_pre");
    st = lua_dobuffer_(L, buf, (size_t)n, "coop_cmd");
    lua_getglobal_(L, "__out");
    {
        size_t ol = 0;
        const char *o = lua_checklstr_(L, o_gettop(L), &ol);
        logf_("cmd executed (%ld bytes) status=%d out(%u)=%s", n, st, (unsigned)ol, o ? o : "(null)");
    }
    lua_settop_(L, top);
    free(buf);
}


static int lua_eval(const char *code, char *out, size_t on)
{
    void *L;
    int top, st;
    size_t ol = 0;
    const char *o;
    out[0] = 0;
    if (g_nstates == 0) return -1;
    L = g_states[0].L;
    top = o_gettop(L);
    lua_dobuffer_(L, "__out = ''", 10, "coop_pre");
    st = lua_dobuffer_(L, code, strlen(code), "coop_eval");
    lua_getglobal_(L, "__out");
    o = lua_checklstr_(L, o_gettop(L), &ol);
    if (o) { strncpy(out, o, on - 1); out[on - 1] = 0; }
    lua_settop_(L, top);
    return st;
}


/* ---- native peek commands (file coop_native.txt, run on the main thread) ---- */
#define RVA_ENTMGR_PTR 0x1644e80
#define RVA_GETENTITY  0x55820
typedef void *(__attribute__((thiscall)) *getent_t)(void *mgr, void **out, unsigned lo, unsigned hi);
#define RVA_BODY_VTABLE 0xE67658
static BYTE *g_body, *g_bodymat;
static unsigned g_findtries;   /* findbody tries since the body was last lost (3 s apart for 5 tries, then 60 s) */
static BYTE **g_av_body_p;
static int g_walk;
static float g_walk_c[3], g_walk_r, g_walk_secs, g_walk_speed;
/* avatar mode state, defined with the avatar code below (used by the `avmode` command) */
static int g_av_np;
static char g_av_arch[96];
static float g_av_yawoff, g_av_off[2];
static unsigned long long g_av_id;
static int g_npc_role;            /* npcsync: 1 host, 2 join */
static float g_npc_rad = 80.0f;
static void stim_install(unsigned long long id, int slot);
static void npc_stat(void);
static int player_ready(unsigned long long me);
static void npc_join_tick(DWORD now);
static int g_hitsync = 1, g_st_verbose, g_npcev_left;
static int g_npcanim = 2;           /* npcanim 0|1|2: puppets take the host NPCs' animation graph inputs (2: the pose too) */
static int g_join_tp;              /* the joiner was put next to the host once */
static int g_npcrespawn;            /* npcrespawn 1: replace puppets that run an action of their own (off: replacements are
                                     * spawned from the generic archetype and look different, and actions still differed) */
static void npc_anim_apply(BYTE *mb);
static int g_reinfblock = 1;         /* reinfblock 0|1: the joiner's world spawns no reinforcements of its own */
static int g_npcdiff;                /* npcdiff 0|1: log each live puppet's error against the host once a second */
static int g_npcbullets = 1;   /* npcbullets 0|1: the host sends an NPC's bullets, not only its trigger pulls */
static int g_npcfire = 1;   /* npcfire 0|1: puppets replay the host's trigger pulls */
static int g_npcfirevar = 1;  /* npcfirevar 0 block only | 1 + event 0x121ADE93 | 2 + request FUN_1012F130 | 3 + both (research: which call crashes) */
static int g_npcnofire;  /* npcnofire 0|1 (test): puppets on the joiner do not fire */
static int g_avai = 1, g_avai_missing;  /* avai 0|1 (default 1 since 2027-01-02): on the host the avatar is coop.PawnPlayerAI (AI component; needs the make_avatar_ai.py patch). NPCs fight it with tgtav 2 */
static int g_mislog = 1;             /* mislog 0|1|2: mission log (mis_install) */
static void mis_dump(void);
static int g_missync;
static int *mis_wallet(void);
static void skin_set(const char *n);
static void vkey_cmd(int key, int ms);
static void dn_hurtme(int amount);
static void dn_set(int on);
static volatile LONG g_vk_key, g_vk_stage;
static void vmouse_cmd(int x, int y);
static int g_voice, g_voicelog;
static char g_beside[64];

static void beside_cmd(const char *arch, float right, float back);
static void voice_hurt(int type, int amount);
static int g_cflog;                  /* cflog 0|1: ceasefire research log (cf_tick) */
static int g_almsync = 1;            /* almsync 0|1: the joiner's town alarm raises the host's (ALM1, cf_tick) */
static DWORD g_alm_pending;           /* host: an ALM1 arrived and the host's town is not alarmed yet */
static int g_alm_force;               /* almsend (test): send ALM1 as if our town alarm had risen */
static int g_alm_kicks;               /* host: kicks for the current ALM1 */
static int g_alm_host;                /* host: our town alarm / joiner: the host's, from the NPC packets */
static unsigned long long g_alm_zone = ~0ULL;   /* our town's zone id while alarmed (status +0x1A0) */
static unsigned long long g_alm_zone_rx = ~0ULL;   /* joiner: the host's zone id */
/* raise our town alarm now (status [[D+1607408]+0xC]: +0x198, zone +0x1A0): the game itself recounts it from the AI
 * agents every few seconds (FUN_1095d5a0), which left the copies up to 3 s apart; the next recount keeps it up as long
 * as an NPC fights (on the joiner the puppets carry the host's combat states) */
static void alm_set(unsigned long long zone)
{
    BYTE *g = *(BYTE **)(g_base + 0x1607408), *s = g && !IsBadReadPtr(g + 0xC, 4) ? *(BYTE **)(g + 0xC) : NULL;
    if (!s || IsBadReadPtr(s + 0x198, 0x10) || s[0x198]) return;
    s[0x198] = 1;
    if (*(unsigned long long *)(s + 0x1A0) == ~0ULL && zone != ~0ULL) *(unsigned long long *)(s + 0x1A0) = zone;
    { static DWORD lastlog; if (GetTickCount() - lastlog > 5000) logf_("almsync: town alarm set here from the other copy (zone %016llx)", zone); lastlog = GetTickCount(); }
}
static int g_agentlist = 1, g_agentcmp;  /* agentlist 0|1: NPCs from the game's agent list (agent_list_walk); 2: compare once with a memory scan */
static double g_scanms = 2.0;         /* scanms <ms>: time budget per frame of the NPC / vehicle memory scans (0 = bytes only) */
static void br_start(int port);
static int threat_post(float rad);
static void tgt_scan(void);
static int tgt_swap(void);
static void tgt_wbp(int nmax);
static void tgtav_tick(void);
static void tgt_why(void);
static DWORD g_agupd_real;
static int g_tgtav = 2;               /* tgtav 0|1|2: host NPCs nearer the joiner's avatar take it as the player: 1 in their threat scan, 2 (default) in their whole update */
static int g_pvpimpact;               /* pvpimpact 0|1: collisions with the avatar and type 7 impacts between players do damage (default 0: dropped) */
static int g_pupdmg;                  /* pupdmg 0|1: joiner, damage on puppets from anything but our player lands locally (default 0: dropped, the host decides) */
static int g_pdmglog;                 /* pdmglog 0|1: log what reaches the player damage handler 6A2880 (research) */
static unsigned g_coll_seen;
static int g_colllog;                 /* colllog 0|1: log who builds collision stims near the avatar (research) */
static float av_dist_me(void);
static float npc_hp(BYTE *obj, float *hpmax);
static unsigned long long g_hplock;  /* hplock <entity id>|0: health back to full every frame (a mortal player who does not die, for AI tests) */
static int g_fpscap;                /* fpscap N: at most N frames a second (0 = off) */
static int g_npcyaw;
static int g_spinlog;
static void spin_tick(DWORD now);
static int g_acstream;               /* acstream 0|1: animcheck probe stream (ac_tick) */
static FILE *g_acf;
static int g_perf = 1;                /* perf 0|1: frame timing log (perf_frame) */
static int g_cfav = 1;               /* cfav 0|1 (default 1, goes with avai): the avatar loses the ceasefire protection while the host's town is alarmed */
static int g_npchitsrc = 1;          /* npchitsrc 0|1: the joiner's hits reach the host NPC as hits by the host's player (its AI ignores the avatar) */
static int g_npcinterp = 300;        /* npcinterp <ms>: puppets are placed on the host's path this far back; 0 = NetPlayer physics */
static DWORD g_np_react[64];     /* joiner: the puppet plays its own reaction until then (NRE1): host anim vars wait */
static unsigned g_npf_shown[64], g_npf_skip[64][3], g_npf_stale[64];   /* puppet shots shown / skipped (far, layer 0 unset, mounted), stale pulls, per 10 s */
static unsigned long long g_dd_id;   /* dumpd: NPC whose desired-state block is logged */
static DWORD g_dd_until;  /* hit sync on by default; stimlog turns on event logging */
static void av_remove(void);
static void av_forget(void);
static DWORD g_av_gone_at;   /* when the avatar entity vanished (the world was rebuilt: a load) */
static int g_rld_force;
static int g_mk_sign = 1;     /* mapsign -1 flips the turn of the avatar arrow on the map if it turns the wrong way */
static float g_mk_dbg[2];     /* mapdbg <dx> <dy>: extra offset of the avatar arrow in map units (test) */
/* maparch <archetype>: overrides the other player's arrow (empty: by role). coop.PeerPosition is the player arrow in
 * yellow, added to the test copies' patch archive (tools/make_peer_arrow.py); without it all arrows stay green */
static char g_mk_arch[96];
static float g_mk_yaw;        /* mapyaw <degrees>: turn added for a model whose arrow points elsewhere at yaw 0 */
static int g_mk_respawn;
static void *np_slot(BYTE *obj, int slot, unsigned k0, unsigned k1, unsigned k2);
static int g_ws_role;
static BYTE *env_obj(void);
static int g_mf_on;
static void *g_xh_vt[64], *g_xh_orig, *g_xh_obj;
static int g_xh_n;
/* watchd: per-frame change log of an observed pawn's memento state and DesiredData flags */
static unsigned long long g_wd_id;
static unsigned g_wd_n;
static BYTE *entity_obj(unsigned long long id, void **holder_out);
static void watchd_tick(void)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    static unsigned last[8];
    void *holder = NULL;
    BYTE *obj, *pawn, *m = NULL;
    unsigned cur[8];
    int k;
    if (!g_wd_id || g_wd_n > 400) return;
    obj = entity_obj(g_wd_id, &holder);
    if (holder) (*(int *)((BYTE *)holder + 8))--;
    if (!obj) return;
    pawn = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
    {
        void **cs = *(void ***)(obj + 0x9C);
        int n = *(int *)(obj + 0xA0);
        for (k = 0; cs && k < n && k < 64; k++)
            if (cs[k] && !IsBadReadPtr(cs[k], 0x174) && *(DWORD *)cs[k] == (DWORD)(g_base + 0xE1AE00)) { m = *(BYTE **)((BYTE *)cs[k] + 0x170); break; }
    }
    if (!pawn) return;
    cur[0] = *(unsigned *)(pawn + 0x144); cur[1] = pawn[0x140 + 0xA4];
    cur[2] = m ? m[0x104] : 0xEE; cur[3] = m ? m[0x110] : 0xEE; cur[4] = m ? m[0x11C] : 0xEE;
    cur[5] = m ? *(unsigned *)(m + 0x264) : 0; cur[6] = m ? *(unsigned *)(m + 0x1A0) : 0; cur[7] = pawn[0xD8 + 0x52];
    if (memcmp(cur, last, sizeof cur)) {
        g_wd_n++;
        logf_("watchd %u: D+4..7 %08x D+A4 %u | mem 104=%u 110=%u 11C=%u 264=%08x 1A0=%08x | pawn+D8+52 %u", GetTickCount(), cur[0], cur[1],
              cur[2], cur[3], cur[4], cur[5], cur[6], cur[7]);
        memcpy(last, cur, sizeof cur);
    }
}

/* evlog: event types seen by an observed pawn's base beautifier */
static void *g_ev_vt[64], *g_ev_orig;
static unsigned g_ev_ids[64], g_ev_cnt[64];
static int g_ev_n;
static unsigned __attribute__((thiscall)) ev_hook(void *self, int *ev)
{
    if (ev && !IsBadReadPtr(ev, 8)) {
        typedef BYTE *(__attribute__((thiscall)) *type_t)(void *o);
        BYTE *ty = ((type_t)(*(void ***)ev)[1])(ev);
        if (ty && !IsBadReadPtr(ty, 0x20)) {
            unsigned depth = *(unsigned *)(ty + 4), last = depth >= 1 && depth < 6 ? *(unsigned *)(ty + 4 + 4 * depth) : 0;
            int i;
            for (i = 0; i < g_ev_n && g_ev_ids[i] != last; i++) ;
            if (i == g_ev_n && g_ev_n < 64) { g_ev_ids[g_ev_n] = last; g_ev_cnt[g_ev_n++] = 0;
                logf_("evlog: new event type %08x (depth %u, ids %08x %08x %08x %08x %08x), event %p", last, depth, *(unsigned *)(ty + 8),
                      *(unsigned *)(ty + 0xC), *(unsigned *)(ty + 0x10), *(unsigned *)(ty + 0x14), *(unsigned *)(ty + 0x18), ev); }
            if (i < 64 && ++g_ev_cnt[i] % 50 == 0) logf_("evlog: type %08x seen %u times", last, g_ev_cnt[i]);
        }
    }
    return ((unsigned (__attribute__((thiscall)) *)(void *, int *))g_ev_orig)(self, ev);
}
static void __attribute__((thiscall)) xshot_hook(void *self, void *pawn);
static unsigned g_xh_calls;
static float g_av_kp = 0.0f;           /* avatar position-error gain (avkp <k>), 0 = off (did not help, see notes) */
static unsigned g_av_directfire = 2; /* 0 state (not working yet), 1 direct: weapon vf+0x80 + event, 2 event only */
static int g_av_fake;
static float g_av_fake_c[3], g_av_fake_r, g_av_fake_secs, g_av_fake_speed;
static DWORD g_av_fake_t0, g_av_fake_last;
static DWORD g_walk_t0;
static int g_net_cfg;  /* 1 = start requested, 2 = running */
static unsigned g_net_lport, g_net_pport;
static char g_net_pip[32];
static unsigned long long g_net_id;
static char g_natpath[MAX_PATH];
static int g_hold;
static unsigned long long g_hold_id;
static float g_hold_pos[3];
static unsigned long g_hold_ticks;

/* ---- resources an entity has streamed in for itself: CDynamicDeploadComponent (component key FDFC14) +0x10 is a
 * CResourceContainer (vtable E38B20): children at +0x28, count +0x2C, loaded children +0x34; a resource has its
 * refcount at +4, its id (CRC32 of the lowercase path) at +0x1C, vf+4 its type {name, ...}, vf+0x18 "loaded",
 * vf+0x48 find(&id), vf+0x60 add, vf+0x64 remove. The AI adds what an action needs (FUN_10543f40) and removes it
 * after (FUN_10543f70): the smart terrain executor (9AB190) adds the STP's CAIWorkspaceResource. ---- */
static const char *res_type(BYTE *r)
{
    typedef const char ***(__attribute__((thiscall)) *tf_t)(void *);
    const char ***t;
    if (!r || IsBadReadPtr(r, 0x30) || IsBadReadPtr(*(void **)r, 0x1C)) return "?";
    t = ((tf_t)(*(void ***)r)[1])(r);
    if (!t || IsBadReadPtr(t, 8) || IsBadReadPtr(*t, 4)) return "?";
    return (const char *)*t;
}
static BYTE *dep_container(BYTE *obj)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    BYTE *c = obj ? ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDFC14)) : NULL, *k;
    if (!c || IsBadReadPtr(c + 0x10, 4) || !(k = *(BYTE **)(c + 0x10)) || IsBadReadPtr(k, 0x38)) return NULL;
    return k;
}
static void dep_log(unsigned long long id, BYTE *obj)
{
    typedef char (__attribute__((thiscall)) *lf_t)(void *);
    BYTE *k = dep_container(obj), **ch, **cc;
    unsigned i, j, n, m;
    if (!k) { logf_("deplist %llu: no depload component", id); return; }
    n = *(unsigned *)(k + 0x2C); ch = *(BYTE ***)(k + 0x28);
    logf_("deplist %llu: container %p (%s) %u children, %u loaded", id, k, res_type(k), n, *(unsigned *)(k + 0x34));
    if (n > 64 || IsBadReadPtr(ch, n * 4)) return;
    for (i = 0; i < n; i++) {
        BYTE *r = ch[i];
        if (!r || IsBadReadPtr(r, 0x38)) { logf_("  [%u] %p unreadable", i, r); continue; }
        logf_("  [%u] %p %s id %08x refs %d state %d loaded %d, %u children", i, r, res_type(r), *(unsigned *)(r + 0x1C),
              *(int *)(r + 4), *(short *)(r + 8), (int)((lf_t)(*(void ***)r)[6])(r), *(unsigned *)(r + 0x2C));
        m = *(unsigned *)(r + 0x2C); cc = *(BYTE ***)(r + 0x28);
        if (m > 64 || IsBadReadPtr(cc, m * 4)) continue;
        for (j = 0; j < m; j++)
            if (cc[j] && !IsBadReadPtr(cc[j], 0x20))
                logf_("      %s id %08x", res_type(cc[j]), *(unsigned *)(cc[j] + 0x1C));
    }
}
static void hexdump_(const BYTE *p, int len)
{
    int i, j;
    for (i = 0; i < len; i += 16) {
        char line[256];
        int o = snprintf(line, sizeof line, "%08lx:", (unsigned long)(p + i));
        for (j = 0; j < 16 && i + j + 4 <= len; j += 4) {
            unsigned v = *(const unsigned *)(p + i + j);
            float f = *(const float *)(p + i + j);
            if (f > -1e6f && f < 1e6f && (f > 1e-3f || f < -1e-3f)) o += snprintf(line + o, sizeof line - o, " %08x(%.3f)", v, f);
            else o += snprintf(line + o, sizeof line - o, " %08x", v);
        }
        logf_("%s", line);
    }
}


static int safe_read(const void *addr, void *buf, size_t n)
{
    SIZE_T got = 0;
    return ReadProcessMemory(GetCurrentProcess(), addr, buf, n, &got) && got == n;
}

static LONG WINAPI crash_filter(EXCEPTION_POINTERS *ep)
{
    char mod[96];
    caller_str(ep->ExceptionRecord->ExceptionAddress, mod, sizeof mod);
    logf_("CRASH: code %08lx at %s (access address %p)", (unsigned long)ep->ExceptionRecord->ExceptionCode, mod,
          ep->ExceptionRecord->NumberParameters > 1 ? (void *)ep->ExceptionRecord->ExceptionInformation[1] : NULL);
    return EXCEPTION_CONTINUE_SEARCH;
}
WINBASEAPI PVOID WINAPI AddVectoredExceptionHandler(ULONG, PVECTORED_EXCEPTION_HANDLER);
/* guarded calls into the game's ThirdParty encoder (enc_safe): the encoder dereferences pawn state that is null while
 * a pawn dies, is rescued or loads (Dunia+0x493bb0, read of +0x2C); an access violation inside it jumps back to the
 * guarded call, which skips that packet. The SEH chain (fs:[0]) is put back to its value at the call. */
static void *g_enc_jb[5];
static volatile int g_enc_guard;
static DWORD g_enc_seh, g_enc_tid;
static LONG WINAPI veh_filter(EXCEPTION_POINTERS *ep)
{
    static int n;
    if (g_enc_guard && ep->ExceptionRecord->ExceptionCode == 0xC0000005 && GetCurrentThreadId() == g_enc_tid) {
        DWORD seh = g_enc_seh;
        g_enc_guard = 0;
        __asm__ volatile("movl %0, %%fs:0" : : "r"(seh) : "memory");
        __builtin_longjmp(g_enc_jb, 1);
    }
    if (ep->ExceptionRecord->ExceptionCode == 0xC0000005 && n < 30) {
        char mod[96];
        caller_str(ep->ExceptionRecord->ExceptionAddress, mod, sizeof mod);
        /* IsBadReadPtr's own caught faults (scans) would use up the 30 entries before a real crash */
        if (!_strnicmp(mod, "KERNEL32", 8) || !_strnicmp(mod, "KERNELBASE", 10)) return EXCEPTION_CONTINUE_SEARCH;
        n++;
        logf_("ACCESS VIOLATION #%d at %s, %s address %p", n, mod, ep->ExceptionRecord->ExceptionInformation[0] ? "write" : "read",
              (void *)ep->ExceptionRecord->ExceptionInformation[1]);
        if (n <= 3) {
            /* stack: values on the stack that point into Dunia.dll or the probe are likely return addresses */
            DWORD *sp = (DWORD *)ep->ContextRecord->Esp, v, me;
            char line[600];
            MEMORY_BASIC_INFORMATION mi;
            VirtualQuery((void *)&veh_filter, &mi, sizeof mi);
            me = (DWORD)(ULONG_PTR)mi.AllocationBase;
            int k, c = 0, o = snprintf(line, sizeof line, "  regs eax %08lx ebx %08lx ecx %08lx edx %08lx esi %08lx edi %08lx esp %08lx ebp %08lx; stack:",
                                       ep->ContextRecord->Eax, ep->ContextRecord->Ebx, ep->ContextRecord->Ecx, ep->ContextRecord->Edx,
                                       ep->ContextRecord->Esi, ep->ContextRecord->Edi, ep->ContextRecord->Esp, ep->ContextRecord->Ebp);
            for (k = 0; k < 1024 && c < 24 && o < (int)sizeof line - 24; k++) {
                if (!safe_read(sp + k, &v, 4)) break;
                if (v >= (DWORD)(ULONG_PTR)g_base + 0x1000 && v < (DWORD)(ULONG_PTR)g_base + 0x1000000) { o += snprintf(line + o, sizeof line - o, " D+%lx", v - (DWORD)(ULONG_PTR)g_base); c++; }
                else if (v - me < 0x80000u) { o += snprintf(line + o, sizeof line - o, " P+%lx", v - me); c++; }
            }
            logf_("%s", line);
        }
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static BYTE *entity_obj(unsigned long long id, void **holder_out);
/* exclude: a body to skip (the local player's when binding the avatar: both stand on the same spot
 * after loading the same save, so the nearest body would otherwise be the player's own) */
static int find_body(unsigned long long id, BYTE **body_out, BYTE **mat_out, const BYTE *exclude)
{
    void *holder = NULL;
    BYTE *obj = entity_obj(id, &holder);
    float ex, ey, ez, best = 1.0f;
    MEMORY_BASIC_INFORMATION mbi;
    BYTE *p = NULL;
    int found = 0;
    unsigned vt = (unsigned)(g_base + RVA_BODY_VTABLE);
    if (!obj) { logf_("findbody %llu: no entity", id); return 0; }
    ex = *(float *)(obj + 0x60); ey = *(float *)(obj + 0x64); ez = *(float *)(obj + 0x68);
    if (holder) (*(int *)((BYTE *)holder + 8))--;
    *body_out = NULL; *mat_out = NULL;
    {
        static BYTE chunk[0x10000 + 0x40];
        while (VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi) {
            if (mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) && (mbi.Protect & PAGE_READWRITE) && mbi.RegionSize < 0x20000000) {
                BYTE *base = (BYTE *)mbi.BaseAddress, *rend = base + mbi.RegionSize;
                BYTE *c;
                for (c = base; c < rend; c += 0x10000) {
                    size_t n = (size_t)(rend - c);
                    size_t k;
                    if (n > sizeof chunk) n = sizeof chunk;
                    if (!safe_read(c, chunk, n)) continue;
                    for (k = 0; k + 4 <= n && k < 0x10000; k += 4) {
                        if (*(unsigned *)(chunk + k) == vt && k + 0x1C <= n && c + k != exclude) {
                            BYTE *m = *(BYTE **)(chunk + k + 0x18);
                            float f[3];
                            if (safe_read(m + 0x30, f, sizeof f)) {
                                float d = fabsf(f[0] - ex) + fabsf(f[1] - ey) + fabsf(f[2] - ez);
                                if (d < 1.0f) {
                                    logf_("findbody: body %p matrix %p pos %.3f %.3f %.3f (dist %.3f)", c + k, m, f[0], f[1], f[2], d);
                                    found++;
                                    if (d < best) { best = d; *body_out = c + k; *mat_out = m; }
                                }
                            }
                        }
                    }
                }
            }
            p = (BYTE *)mbi.BaseAddress + mbi.RegionSize;
        }
    }
    logf_("findbody done: %d match(es) near entity %.3f %.3f %.3f, nearest dist %.3f", found, ex, ey, ez, *body_out ? best : -1.0f);
    return *body_out != NULL;
}
/* give the NetPlayer avatar a weapon the way the Lua AddWeapon handler (LAB_109f9310) does for the local player:
 * spawn the weapon entity, CWeapon comp (key FE01F8), category = *(vf+0x8C()), inventory = FUN_1007e140(pawn comp),
 * the old weapon of that category FUN_10129de0 -> FUN_1012e3e0(old, 0) and its entity removed, FUN_101289f0(weapon),
 * then select it like SelectWeapon (FUN_1012ce80 -> FUN_1012b9b0: inventory weapon mode +0x78 = 1, current weapon) */
static int pawn_give_weapon(BYTE *obj, const char *arch, const char *who);
static void *g_last_gadget;          /* gadget component pawn_give_weapon added last */
static unsigned long long g_last_wid;  /* weapon entity pawn_give_weapon added last (0 = a gadget or nothing) */
/* weapons the avatar already carries, by archetype: switching back to one only selects it (as the player's own
 * switch does: holster / draw animations). Spawning a new entity on every switch swapped the weapon in the hands
 * at once, sometimes leaving them empty. */
static struct { char arch[96]; unsigned long long wid; } g_av_wc[8];
static void *g_av_mapcomp;           /* the avatar's map gadget component while it holds the map */
static unsigned long long g_av_gps;  /* the avatar's own GPS entity while it holds the map (0 none) */
/* The GPS in the other hand while the map is out. The map's UseStrategy (gadget comp +0x10, vtable E99EC0) owns a
 * compass (gadgets.Equipped.CompassSingle, handle at +0x108) that its open method (vf slot 15, FUN_106edcc0) puts in
 * the hand - only for a player who uses the map. That compass stays invisible on the avatar even when taken into its
 * hand and shown, while a freshly spawned CompassSingle is drawn once the Lua SetVisibility shows it. So the avatar
 * gets its own: spawned, bound to the pawn's hand animation by its gadget comp FUN_10156b40(pawn comp) (what
 * FUN_106edcc0 does), shown; removed when the map goes away (in_hand 0, which also forgets the map). */
static void av_compass(int in_hand)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    typedef void (__attribute__((thiscall)) *take_t)(void *gadget, void *pawn);
    char code[200], out[64];
    void *hd = NULL, *gh = NULL, *pawn, *gc;
    BYTE *obj, *gobj;
    if (!in_hand) {
        g_av_mapcomp = NULL;
        if (g_av_gps && !g_quitting) { snprintf(code, sizeof code, "RemoveEntity('%llu') __out = 'ok'", g_av_gps); lua_eval(code, out, sizeof out); logf_("avgps: GPS %llu removed", g_av_gps); }
        g_av_gps = 0;
        return;
    }
    obj = g_av_id ? entity_obj(g_av_id, &hd) : NULL;
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    pawn = obj ? ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C)) : NULL;
    if (!pawn) return;
    if (!g_av_gps) {
        snprintf(code, sizeof code, "__out = tostring(SpawnEntityFromArchetype('gadgets.Equipped.CompassSingle', %.3f, %.3f, %.3f, 0, 0, 0))",
                 *(float *)(obj + 0x60), *(float *)(obj + 0x64), *(float *)(obj + 0x68) + 1.2f);
        lua_eval(code, out, sizeof out);
        g_av_gps = strtoull(out, NULL, 10);
        if (g_av_gps == 0xFFFFFFFFFFFFFFFFull) g_av_gps = 0;
    }
    gobj = g_av_gps ? entity_obj(g_av_gps, &gh) : NULL;
    if (gh) (*(int *)((BYTE *)gh + 8))--;
    gc = gobj ? ((gcomp_t)(g_base + 0x4E2CC0))(gobj, (void *)(g_base + 0xFDFFB4)) : NULL;
    if (!gc) { logf_("avgps: GPS spawn failed (%s, entity %p)", out, gobj); return; }
    ((take_t)(g_base + 0x156B40))(gc, pawn);
    snprintf(code, sizeof code, "SetVisibility('%llu', true) __out = 'ok'", g_av_gps);
    lua_eval(code, out, sizeof out);
    logf_("avgps: GPS %llu in the avatar's hand, shown", g_av_gps);
}
/* holster what a pawn holds (FUN_1012b340 on its inventory, what the Lua HolsterWeapon does for the player); a gadget
 * in the hands (map / GPS: inventory impl +0x74 = 2) is put away with FUN_1012b350 */
static void pawn_holster(BYTE *obj)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    typedef void *(__fastcall *inv_t)(void *pawn);
    typedef int (__attribute__((thiscall)) *iget_t)(void *inv);
    typedef void (__attribute__((thiscall)) *inv0_t)(void *inv);
    void *pawn = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C)), *inv;
    BYTE *impl;
    if (!pawn || !(inv = ((inv_t)(g_base + 0x7E140))(pawn))) return;
    impl = *(BYTE **)((BYTE *)inv + 4);
    if (impl && *(int *)(impl + 0x74) == 2) ((inv0_t)(g_base + 0x12B350))(inv);
    if (((iget_t)(g_base + 0x125F40))(inv) == 1) ((inv0_t)(g_base + 0x12B340))(inv);
}
/* select a weapon the avatar already carries: 0 when it has none of that archetype in its slot any more */
static int av_select_cached(const char *arch)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    typedef void *(__fastcall *inv_t)(void *pawn);
    typedef unsigned (__attribute__((thiscall)) *slot_t)(void *weapon);
    typedef void *(__attribute__((thiscall)) *inslot_t)(void *inv, unsigned slot);
    typedef void (__attribute__((thiscall)) *sel_t)(void *inv, unsigned *cat);
    void *hd = NULL, *wh = NULL, *pawn, *wc, *inv;
    BYTE *obj, *wobj;
    unsigned slot, cat;
    int i;
    for (i = 0; i < 8; i++) if (g_av_wc[i].wid && !strcmp(g_av_wc[i].arch, arch)) break;
    if (i == 8 || !g_av_id) return 0;
    obj = entity_obj(g_av_id, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    wobj = entity_obj(g_av_wc[i].wid, &wh);
    if (wh) (*(int *)((BYTE *)wh + 8))--;
    if (!obj || !wobj || !(pawn = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C))) ||
        !(wc = ((gcomp_t)(g_base + 0x4E2CC0))(wobj, (void *)(g_base + 0xFE01F8))) || !(inv = ((inv_t)(g_base + 0x7E140))(pawn))) {
        g_av_wc[i].wid = 0; return 0;
    }
    slot = ((slot_t)(*(void ***)wc)[0x8C / 4])(wc);
    if (((inslot_t)(g_base + 0x129DE0))(inv, slot) != wc || IsBadReadPtr((void *)slot, 4)) { g_av_wc[i].wid = 0; return 0; }
    cat = *(unsigned *)slot;
    ((sel_t)(g_base + 0x12CE80))(inv, &cat);
    logf_("avweapon: %s already carried (entity %llu), selected", arch, g_av_wc[i].wid);
    return 1;
}
static void av_cache_weapon(const char *arch, unsigned long long wid)
{
    int i, j = -1;
    for (i = 0; i < 8; i++) {
        if (g_av_wc[i].wid && !strcmp(g_av_wc[i].arch, arch)) { j = i; break; }
        if (!g_av_wc[i].wid && j < 0) j = i;
    }
    if (j < 0) j = 0;
    snprintf(g_av_wc[j].arch, sizeof g_av_wc[j].arch, "%s", arch); g_av_wc[j].wid = wid;
}
static int av_give_weapon(const char *arch)
{
    void *holder = NULL;
    BYTE *obj = g_av_id ? entity_obj(g_av_id, &holder) : NULL;
    if (holder) (*(int *)((BYTE *)holder + 8))--;
    if (!obj) { logf_("avweapon: no avatar"); return 0; }
    return pawn_give_weapon(obj, arch, "avweapon");
}
/* the same for any pawn entity (the avatar, NPC puppets); who prefixes the log lines */
static int pawn_give_weapon(BYTE *obj, const char *arch, const char *who)
{
    typedef void *(__fastcall *inv_t)(void *pawn);
    typedef unsigned (__attribute__((thiscall)) *slot_t)(void *weapon);
    typedef void *(__attribute__((thiscall)) *inslot_t)(void *inv, unsigned slot);
    typedef void (__attribute__((thiscall)) *drop_t)(void *inv, void *weapon, int f);
    typedef void (__attribute__((thiscall)) *add_t)(void *inv, void *weapon);
    typedef void *(__attribute__((thiscall)) *cur_t)(void *inv);
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    char code[256], out[64];
    void *wholder = NULL, *pawn, *wc, *inv, *old;
    BYTE *wobj;
    unsigned long long wid;
    unsigned slot;
    snprintf(code, sizeof code, "__out = tostring(SpawnEntityFromArchetype('%s', %.3f, %.3f, %.3f, 0, 0, 0))", arch,
             *(float *)(obj + 0x60), *(float *)(obj + 0x64), *(float *)(obj + 0x68) + 1.0f);
    lua_eval(code, out, sizeof out);
    wid = strtoull(out, NULL, 10);
    wobj = (wid && wid != 0xFFFFFFFFFFFFFFFFull) ? entity_obj(wid, &wholder) : NULL;
    if (wholder) (*(int *)((BYTE *)wholder + 8))--;
    if (!wobj) { logf_("%s: spawn of %s failed (%s)", who, arch, out); return 0; }
    pawn = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
    wc = ((gcomp_t)(g_base + 0x4E2CC0))(wobj, (void *)(g_base + 0xFE01F8));
    g_last_wid = wc ? wid : 0;
    if (pawn && !wc && (wc = ((gcomp_t)(g_base + 0x4E2CC0))(wobj, (void *)(g_base + 0xFDFFB4)))) {
        /* a gadget (map / GPS), added like the Lua AddGadget handler (LAB_109f9460) does: slot = vf+0x8C, the old
         * gadget of that slot FUN_10129df0 -> FUN_1012e3f0, FUN_10149ec0(3), FUN_10128a00; then taken into the hands
         * by category (FUN_1012e410 -> FUN_1012d730: holsters the weapon, impl +0x24 / +0x78 = 2, draws the gadget) */
        typedef void *(__attribute__((thiscall)) *gslot_t)(void *inv, void *slot);
        typedef void (__attribute__((thiscall)) *inv1_t)(void *inv, void *p);
        typedef int (__attribute__((thiscall)) *cnt_t)(void *gadget, int n);
        typedef void (__attribute__((thiscall)) *sel_t)(void *inv, unsigned *cat);
        unsigned cat;
        slot = ((slot_t)(*(void ***)wc)[0x8C / 4])(wc);
        inv = ((inv_t)(g_base + 0x7E140))(pawn);
        if (!inv) { logf_("%s: pawn has no inventory", who); return 0; }
        old = ((gslot_t)(g_base + 0x129DF0))(inv, (void *)slot);
        if (old) { void *oh = *(void **)((BYTE *)old + 8); ((inv1_t)(g_base + 0x12E3F0))(inv, old); if (oh) { snprintf(code, sizeof code, "RemoveEntity('%llu') __out = 'ok'", *(unsigned long long *)oh); lua_eval(code, out, sizeof out); } }
        ((cnt_t)(g_base + 0x149EC0))(wc, 3);
        ((inv1_t)(g_base + 0x128A00))(inv, wc);
        cat = IsBadReadPtr((void *)slot, 4) ? 0 : *(unsigned *)slot;
        if (cat) ((sel_t)(g_base + 0x12E410))(inv, &cat);
        g_last_gadget = wc;
        logf_("%s: gadget %s entity %llu comp %p category %08x -> inventory %p (old %p), hands %d", who, arch, wid, wc, cat, inv, old,
              *(int *)(*(BYTE **)((BYTE *)inv + 4) + 0x74));
        return 1;
    }
    if (!pawn || !wc) { logf_("%s: pawn %p weapon comp %p (weapon entity %llu)", who, pawn, wc, wid); return 0; }
    slot = ((slot_t)(*(void ***)wc)[0x8C / 4])(wc);
    inv = ((inv_t)(g_base + 0x7E140))(pawn);
    if (!inv) { logf_("%s: pawn has no inventory", who); return 0; }
    old = ((inslot_t)(g_base + 0x129DE0))(inv, slot);
    if (old) { void *oh = *(void **)((BYTE *)old + 8); ((drop_t)(g_base + 0x12E3E0))(inv, old, 0); if (oh) { snprintf(code, sizeof code, "RemoveEntity('%llu') __out = 'ok'", *(unsigned long long *)oh); lua_eval(code, out, sizeof out); } }
    ((add_t)(g_base + 0x1289F0))(inv, wc);
    /* select it like the Lua SelectWeapon (FUN_1012ce80 -> FUN_1012b9b0 with the weapon's category hash, the value
     * at the vf+0x8C pointer): this switches the inventory to weapon mode (+0x78 = 1) and makes it current */
    {
        typedef void (__attribute__((thiscall)) *sel_t)(void *inv, unsigned *cat);
        unsigned cat = IsBadReadPtr((void *)slot, 4) ? 0 : *(unsigned *)slot;
        if (cat) ((sel_t)(g_base + 0x12CE80))(inv, &cat);
        logf_("%s: %s entity %llu weapon %p category %08x -> inventory %p (old %p), current weapon now %p", who, arch, wid, wc,
              cat, inv, old, ((cur_t)(g_base + 0x127DA0))(inv));
    }
    return 1;
}

/* A u64 entry of a pawn's blackboard (pawn component vf+0x7C, read with FUN_1008e610): CurrentVehicleID 0xFD1BA782 =
 * the vehicle the pawn sits in, 0x1BAA9B71 = the vehicle it asked for. ~0 when unset or no pawn. */
static unsigned long long pawn_bb_u64(unsigned long long id, unsigned key)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    typedef void *(__attribute__((thiscall)) *bb_t)(void *pawn);
    typedef void (__attribute__((thiscall)) *bbget_t)(void *bb, const unsigned *key, unsigned long long *out);
    unsigned long long v = ~0ULL;
    void *hd = NULL, *pawn, *bb;
    BYTE *obj = entity_obj(id, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!obj || !(pawn = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C))) || IsBadReadPtr(*(void **)pawn, 0x80)) return v;
    if (!(bb = ((bb_t)(*(void ***)pawn)[0x7C / 4])(pawn))) return v;
    ((bbget_t)(g_base + 0x8E610))(bb, &key, &v);
    return v;
}
/* set an existing u64 blackboard entry (FUN_1008e310); 0 when there is no pawn or blackboard */
static int pawn_bb_set_u64(unsigned long long id, unsigned key, unsigned long long v)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    typedef void *(__attribute__((thiscall)) *bb_t)(void *pawn);
    typedef void (__attribute__((thiscall)) *bbset_t)(void *bb, const unsigned *key, const unsigned long long *val);
    void *hd = NULL, *pawn, *bb;
    BYTE *obj = entity_obj(id, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!obj || !(pawn = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C))) || IsBadReadPtr(*(void **)pawn, 0x80)) return 0;
    if (!(bb = ((bb_t)(*(void ***)pawn)[0x7C / 4])(pawn))) return 0;
    ((bbset_t)(g_base + 0x8E310))(bb, &key, &v);
    return 1;
}

/* ---- vehicles: CVehicle component FDF990, its impl at +0x10 holds the seats (impl +0xC, stride 0x50, count +0x10;
 * seat +0x10 type 1 driver / 2 gunner / 3 passenger, +0x28 user id, +0x30 state 2 = taken). Engine calls, all
 * thiscall on the impl: E1810(pawn comp) = accept a user (picks a free seat, driver first), D8050(seat, pawn comp, 0,
 * -1) = put the pawn in that seat (pawn side 151D50: vehicle pose), E4E70(pawn comp, 0) = get out. ---- */
#define VEH_SEAT_STRIDE 0x50
/* send a state event (hash) to a pawn's state machines: pawn comp vf+0x78 returns its StateDriver, FUN_1029da10 passes
 * the hash to each machine. Seat events: 0x0350C66F in vehicle [10F932AC], 0xF1ACDD97 "exitvehicle" [10F932B0]. */
static void pawn_state_event(BYTE *pawn, unsigned hash)
{
    void *drv = ((void *(__attribute__((thiscall)) *)(void *))(*(void ***)pawn)[0x78 / 4])(pawn);
    if (drv) ((void (__attribute__((thiscall)) *)(void *, unsigned))(g_base + 0x29DA10))(drv, hash);
}
/* the current state object of the pawn's main state machine (the second one; the first runs the reaction layer) */
static BYTE *pawn_state_of(BYTE *obj)
{
    BYTE *pw = ((BYTE *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C)), *drv, *ma, *st;
    if (!pw || !(drv = ((BYTE *(__attribute__((thiscall)) *)(void *))(*(void ***)pw)[0x78 / 4])(pw)) || IsBadReadPtr(drv, 0x14) || *(int *)(drv + 0x10) < 2) return NULL;
    ma = (*(BYTE ***)(drv + 0xC))[1];
    if (!ma || IsBadReadPtr(ma, 0x40) || !(st = *(BYTE **)(ma + 0x18)) || IsBadReadPtr(st, 0x14)) return NULL;
    return st;
}
/* does this state have a way out on that signal (FUN_102ce5c0) */
static int state_takes(const BYTE *st, unsigned sig)
{
    const BYTE *e;
    int q, n;
    if (!st || IsBadReadPtr(st, 0x14) || (n = *(int *)(st + 0x10)) <= 0 || n > 200) return 0;
    e = *(const BYTE **)(st + 0xC);
    if (IsBadReadPtr(e, n * 0x24)) return 0;
    for (q = 0; q < n; q++) if (*(unsigned *)(e + q * 0x24 + 0x10) == sig) return 1;
    return 0;
}
static BYTE *veh_impl(unsigned long long id)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    void *hd = NULL;
    BYTE *obj = entity_obj(id, &hd), *vc, *im;
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!obj || !(vc = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDF990))) || IsBadReadPtr(vc, 0x14)) return NULL;
    im = *(BYTE **)(vc + 0x10);
    return im && !IsBadReadPtr(im, 0x14) && *(unsigned *)(im + 0x10) <= 16 ? im : NULL;
}
static BYTE *pawn_comp_of(unsigned long long id)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    void *hd = NULL;
    BYTE *obj = entity_obj(id, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    return obj ? ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C)) : NULL;
}
static unsigned g_veh_faults;
/* how: 0 = accept (engine picks the seat), 1 = the given seat, 2 = get out, 3 = the pawn's own "enter vehicle" (AI
 * path CDFC60: approach data into its blackboard + the named event; needs the target vehicle 0x1BAA9B71 set first).
 * Fault-safe like enc_safe. */
static int __attribute__((noinline)) veh_seat_call(int how, BYTE *im, int seat, BYTE *pawn)
{
    DWORD seh;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(seh));
    g_enc_seh = seh; g_enc_tid = GetCurrentThreadId();
    if (__builtin_setjmp(g_enc_jb)) {
        g_enc_guard = 0;
        if (++g_veh_faults <= 20) logf_("veh: fault in the seat call %d (%u so far)", how, g_veh_faults);
        return 0;
    }
    g_enc_guard = 1;
    if (how == 3) ((void (__cdecl *)(void *))(g_base + 0xCDFC60))(pawn);
    else if (how == 4) ((int (__attribute__((thiscall)) *)(void *, void *))(g_base + 0xE5740))(im, pawn);
    else if (how == 5) ((int (__attribute__((thiscall)) *)(void *, void *))(g_base + 0xE5B40))(im, pawn);
    else if (how == 0) ((void (__attribute__((thiscall)) *)(void *, void *))(g_base + 0xE1810))(im, pawn);
    else if (how == 1) {
        /* as E1810 does after picking the seat: seat the pawn, then send the in-vehicle event [10F932AC] to its state
         * machines (pawn vf+0x78 = its StateDriver, pawn data +0x4F8; FUN_1029da10(driver, hash) passes it on) */
        ((void (__attribute__((thiscall)) *)(void *, void *, void *, int, int))(g_base + 0xD8050))(im, *(BYTE **)(im + 0xC) + seat * VEH_SEAT_STRIDE, pawn, 0, -1);
        pawn_state_event(pawn, *(unsigned *)(g_base + 0xF932AC));
    }
    else ((void (__attribute__((thiscall)) *)(void *, void *, int))(g_base + 0xE4E70))(im, pawn, 0);
    g_enc_guard = 0;
    return 1;
}
/* seat index of a pawn in a vehicle, or -1 */
static int veh_seat_of(BYTE *im, unsigned long long pawn_id)
{
    unsigned i, n = *(unsigned *)(im + 0x10);
    BYTE *s = *(BYTE **)(im + 0xC);
    if (!s || IsBadReadPtr(s, n * VEH_SEAT_STRIDE)) return -1;
    for (i = 0; i < n; i++) if (*(unsigned long long *)(s + i * VEH_SEAT_STRIDE + 0x28) == pawn_id) return (int)i;
    return -1;
}

#define NANM_VARS 0x70
static unsigned *npc_animvars(BYTE *obj);
static int ms_id_of(const char *name);
static void avatar_ms(const char *name, int layer, int force, float from);
static int ent_ms(unsigned long long eid, const char *name, int layer, int force, float from);
static int g_av_dock;
static float g_av_dockp[4];
static void ms_tree(const char *name);
static int *dn_syringes(void);
static void pair_link(int on);
static void ms_hold(int who, const char *name);
static int ms_pair(int lead, const char *name, int disp);
static void dn_tie(int on);
static int dn_busy(DWORD now);
static int g_dn_vmode;
static float g_dn_tiep[3], g_dn_vdock[4], g_dn_cpos[3], g_dn_cspeed;
static int g_dn_carry;
static volatile int g_dn_state;
static float g_dn_corpse[3], g_dn_cdir[2];
static int g_dn_house;
static float g_dn_eye[3];
static DWORD g_dn_at, g_dn_total;
static int ent_ms_now(BYTE *obj);
static void native_cmd(const char *ln)
{
    unsigned long long id, k0x;
    unsigned long a, pv, k0, k1;
    float fx, fy, fz;
    int n;
    if (sscanf(ln, "peek %lx %d", &a, &n) == 2) {
        if (IsBadReadPtr((void *)a, n)) logf_("peek %lx: unreadable", a);
        else hexdump_((const BYTE *)a, n);
    } else if (sscanf(ln, "ent %llu %d", &id, &n) == 2) {
        void **pm = (void **)(g_base + RVA_ENTMGR_PTR);
        void *holder = NULL;
        void *obj;
        if (IsBadReadPtr(pm, 4) || !*pm) { logf_("ent: entity manager null"); return; }
        ((getent_t)(g_base + RVA_GETENTITY))(*pm, &holder, (unsigned)id, (unsigned)(id >> 32));
        if (!holder || IsBadReadPtr(holder, 16)) { logf_("ent %llu: no holder", id); return; }
        obj = *(void **)((BYTE *)holder + 0xC);
        logf_("ent %llu: holder=%p obj=%p refs=%d", id, holder, obj, *(int *)((BYTE *)holder + 8));
        if (obj && !IsBadReadPtr(obj, n)) { logf_("vtable=%p", *(void **)obj); hexdump_((const BYTE *)obj, n); }
    } else if (sscanf(ln, "pos %llu", &id) == 1) {
        void **pm = (void **)(g_base + RVA_ENTMGR_PTR);
        void *holder = NULL;
        BYTE *obj;
        if (IsBadReadPtr(pm, 4) || !*pm) { logf_("pos: entity manager null"); return; }
        ((getent_t)(g_base + RVA_GETENTITY))(*pm, &holder, (unsigned)id, (unsigned)(id >> 32));
        if (!holder || IsBadReadPtr(holder, 16) || !*(void **)((BYTE *)holder + 0xC)) { logf_("pos %llu: no entity", id); return; }
        obj = *(BYTE **)((BYTE *)holder + 0xC);
        logf_("pos %llu: x=%.3f y=%.3f z=%.3f dir=(%.3f,%.3f)", id, *(float *)(obj + 0x60), *(float *)(obj + 0x64), *(float *)(obj + 0x68), *(float *)(obj + 0x30), *(float *)(obj + 0x34));
    } else if (sscanf(ln, "setpos %llu %f %f %f", &id, &fx, &fy, &fz) == 4) {
        void **pm = (void **)(g_base + RVA_ENTMGR_PTR);
        void *holder = NULL;
        BYTE *obj;
        if (IsBadReadPtr(pm, 4) || !*pm) { logf_("setpos: entity manager null"); return; }
        ((getent_t)(g_base + RVA_GETENTITY))(*pm, &holder, (unsigned)id, (unsigned)(id >> 32));
        if (!holder || IsBadReadPtr(holder, 16) || !*(void **)((BYTE *)holder + 0xC)) { logf_("setpos %llu: no entity", id); return; }
        obj = *(BYTE **)((BYTE *)holder + 0xC);
        *(float *)(obj + 0x60) = fx; *(float *)(obj + 0x64) = fy; *(float *)(obj + 0x68) = fz;
        logf_("setpos %llu: wrote %.3f %.3f %.3f", id, fx, fy, fz);
    } else if (sscanf(ln, "netstart %u %31s %u %llu", &g_net_lport, g_net_pip, &g_net_pport, &g_net_id) == 4) {
        g_net_cfg = 1;
        logf_("netstart requested: local %u peer %s:%u entity %llu", g_net_lport, g_net_pip, g_net_pport, g_net_id);
    } else if (strncmp(ln, "netstop", 7) == 0) {
        g_net_cfg = 0;
        logf_("netstop");
    } else if (sscanf(ln, "walk %f %f %f", &fx, &fy, &fz) == 3) {
        if (!g_bodymat || IsBadReadPtr(g_bodymat, 0x40)) { logf_("walk: no cached body"); return; }
        g_walk_c[0] = *(float *)(g_bodymat + 0x30); g_walk_c[1] = *(float *)(g_bodymat + 0x34); g_walk_c[2] = *(float *)(g_bodymat + 0x38);
        g_walk_r = fx; g_walk_secs = fy; g_walk_speed = fz; g_walk_t0 = GetTickCount(); g_walk = 1;
        logf_("walk: radius %.2f for %.1f s at %.2f m/s around %.2f %.2f %.2f (start on circle edge)", fx, fy, fz, g_walk_c[0], g_walk_c[1], g_walk_c[2]);
    } else if (sscanf(ln, "bodyvel %f %f %f %lx", &fx, &fy, &fz, &a) == 4) {
        if (!g_body || IsBadWritePtr(g_body + a, 12)) { logf_("bodyvel: bad body/offset"); return; }
        *(float *)(g_body + a) = fx; *(float *)(g_body + a + 4) = fy; *(float *)(g_body + a + 8) = fz;
        logf_("bodyvel: wrote %.2f %.2f %.2f at body+0x%lx", fx, fy, fz, a);
    } else if (sscanf(ln, "avvel %f %f %f %lx", &fx, &fy, &fz, &a) == 4) {
        if (!g_av_body_p || !*g_av_body_p || IsBadWritePtr(*g_av_body_p + a, 12)) { logf_("avvel: no avatar body"); return; }
        *(float *)(*g_av_body_p + a) = fx; *(float *)(*g_av_body_p + a + 4) = fy; *(float *)(*g_av_body_p + a + 8) = fz;
        logf_("avvel: wrote %.2f %.2f %.2f at avatar body+0x%lx", fx, fy, fz, a);
    } else if (sscanf(ln, "findvt %lx %lx", &a, &pv) == 2) {
        /* findvt <vtable rva> <back offset> [match]: list objects whose first word is base+rva (chunked, fault-safe
         * reads like findbody) and the 4 words at object-back (e.g. the owner struct around an embedded object);
         * with match, only objects where one of those 4 words equals it */
        static BYTE chunk[0x10000 + 0x40];
        MEMORY_BASIC_INFORMATION mbi;
        BYTE *p = NULL;
        unsigned vt = (unsigned)(g_base + a);
        unsigned long match = 0;
        int found = 0, has_match = sscanf(ln, "findvt %*x %*x %lx", &match) == 1;
        while (VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi && found < 64) {
            if (mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) && (mbi.Protect & PAGE_READWRITE) && mbi.RegionSize < 0x20000000) {
                BYTE *rb = (BYTE *)mbi.BaseAddress, *rend = rb + mbi.RegionSize, *c;
                for (c = rb; c < rend && found < 64; c += 0x10000) {
                    size_t n = (size_t)(rend - c), k;
                    if (n > sizeof chunk) n = sizeof chunk;
                    if (!safe_read(c, chunk, n)) continue;
                    for (k = 0; k + 4 <= n && k < 0x10000 && found < 64; k += 4) {
                        if (*(unsigned *)(chunk + k) == vt) {
                            unsigned w[4] = { 0, 0, 0, 0 };
                            safe_read(c + k - pv, w, sizeof w);
                            if (has_match && w[0] != match && w[1] != match && w[2] != match && w[3] != match) continue;
                            logf_("findvt: object %p, at -0x%lx: %08x %08x %08x %08x", c + k, pv, w[0], w[1], w[2], w[3]);
                            found++;
                        }
                    }
                }
            }
            p = (BYTE *)mbi.BaseAddress + mbi.RegionSize;
        }
        logf_("findvt done: %d object(s) with vtable RVA %lx", found, a);
    } else if (sscanf(ln, "addcomp %llu %lx", &id, &a) == 2) {
        /* addcomp <entity id> <factory rva>: create a component with the engine factory (no args) and attach it
         * with the engine's AddComponent (thiscall on the entity object, RVA 4E0D80: set owner, push, init, activate) */
        typedef void *(*factory_t)(void);
        typedef void (__attribute__((thiscall)) *addcomp_t)(void *ent, void *comp);
        void **pm = (void **)(g_base + RVA_ENTMGR_PTR);
        void *holder = NULL, *comp;
        BYTE *obj;
        if (IsBadReadPtr(pm, 4) || !*pm) { logf_("addcomp: entity manager null"); return; }
        ((getent_t)(g_base + RVA_GETENTITY))(*pm, &holder, (unsigned)id, (unsigned)(id >> 32));
        if (!holder || IsBadReadPtr(holder, 16) || !*(void **)((BYTE *)holder + 0xC)) { logf_("addcomp %llu: no entity", id); return; }
        obj = *(BYTE **)((BYTE *)holder + 0xC);
        logf_("addcomp %llu: entity %p, %u component(s) before", id, obj, *(unsigned *)(obj + 0xA0));
        comp = ((factory_t)(g_base + a))();
        if (!comp) { logf_("addcomp: factory %lx returned null", a); return; }
        logf_("addcomp: factory %lx -> %p (vtable %08x)", a, comp, *(unsigned *)comp);
        ((addcomp_t)(g_base + 0x4E0D80))(obj, comp);
        logf_("addcomp: attached %p, %u component(s) after, comp+8 = %08x", comp, *(unsigned *)(obj + 0xA0), *(unsigned *)((BYTE *)comp + 8));
    } else if (sscanf(ln, "netcompstart %lx %lx", &a, &pv) == 2) {
        /* netcompstart <component address> <remote>: the engine's net component start (thiscall RVA 4EB820) that the
         * net layer calls with 1 for objects announced by a remote station */
        typedef void (__attribute__((thiscall)) *start_t)(void *comp, int remote);
        BYTE *comp = (BYTE *)a;
        if (IsBadReadPtr(comp, 0x190)) { logf_("netcompstart: %lx not readable", a); return; }
        logf_("netcompstart %p: vtable %08x, started byte %u, calling start(%lu)", comp, *(unsigned *)comp, comp[0x44], pv);
        ((start_t)(g_base + 0x4EB820))(comp, (int)pv);
        logf_("netcompstart %p: +40 %08x, chans %08x %08x %08x, roles %u %u %u, mementos %08x %08x %08x %08x, helper %08x",
              comp, *(unsigned *)(comp + 0x40), *(unsigned *)(comp + 0x150), *(unsigned *)(comp + 0x154), *(unsigned *)(comp + 0x158),
              *(unsigned *)(comp + 0x15C), *(unsigned *)(comp + 0x160), *(unsigned *)(comp + 0x164),
              *(unsigned *)(comp + 0x168), *(unsigned *)(comp + 0x16C), *(unsigned *)(comp + 0x170), *(unsigned *)(comp + 0x174),
              *(unsigned *)(comp + 0x180));
    } else if (sscanf(ln, "avfake %f %f %f %f %f %f %f", &g_av_fake_c[0], &g_av_fake_c[1], &g_av_fake_c[2], &g_av_fake_r, &g_av_fake_secs, &g_av_fake_speed, &fx) >= 6) {
        /* avfake <cx> <cy> <cz> <radius> <secs> <speed>: replace the peer's data by a point walking a circle (needs netstart) */
        g_av_fake_t0 = GetTickCount(); g_av_fake_last = 0; g_av_fake = 1;
        logf_("avfake: circle r %.1f around %.2f %.2f %.2f for %.0f s at %.2f m/s", g_av_fake_r, g_av_fake_c[0], g_av_fake_c[1], g_av_fake_c[2], g_av_fake_secs, g_av_fake_speed);
    } else if (strncmp(ln, "avweapon ", 9) == 0) {
        /* avweapon <weapon archetype>: spawn the weapon entity and put it into the avatar's inventory the way the Lua
         * AddWeapon handler (LAB_109f9310) does for the local player: CWeapon comp (key FE01F8), slot = vf+0x8C,
         * inventory = FUN_1007e140(pawn comp), old weapon in that slot FUN_10129de0 -> FUN_1012e3e0(old, 0), then
         * FUN_101289f0(weapon) */
        char arch[96];
        if (sscanf(ln + 9, "%95s", arch) == 1) av_give_weapon(arch);
    } else if (strncmp(ln, "npcs", 4) == 0 && (ln[4] == 0 || ln[4] == ' ')) {
        /* npcs [radius] (read-only census): every AI pawn agent (CPawnAgent, vtable RVA EC5078; agent+4 = pawn entity
         * holder) with entity id, position, distance to our player, health (counters +0x44 -> +0x10 / +0x14) and
         * archetype name (Lua GetEntityName) for those within the radius (default 120 m) */
        typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
        static BYTE chunk[0x10000];
        MEMORY_BASIC_INFORMATION mbi;
        BYTE *p = NULL, *me;
        void *mh = NULL;
        unsigned vt = (unsigned)(g_base + 0xEC5078);
        float rad = 120.0f, mp[3] = { 0, 0, 0 };
        int found = 0, close = 0;
        sscanf(ln + 4, "%f", &rad);
        if (!g_net_id) { char o[32]; lua_eval("__out = tostring(GetLocalPlayerId())", o, sizeof o); g_net_id = strtoull(o, NULL, 10); }
        me = entity_obj(g_net_id, &mh);
        if (mh) (*(int *)((BYTE *)mh + 8))--;
        if (me) memcpy(mp, me + 0x60, sizeof mp);
        while (VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi && found < 400) {
            if (mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) && (mbi.Protect & PAGE_READWRITE) && mbi.RegionSize < 0x20000000) {
                BYTE *rb = (BYTE *)mbi.BaseAddress, *rend = rb + mbi.RegionSize, *c;
                for (c = rb; c < rend && found < 400; c += sizeof chunk) {
                    size_t n = (size_t)(rend - c), k;
                    if (n > sizeof chunk) n = sizeof chunk;
                    if (!safe_read(c, chunk, n)) continue;
                    for (k = 0; k + 8 <= n && found < 400; k += 4) {
                        BYTE *ag = c + k, *holder, *obj, *cc, *hc;
                        float d, hp = -1, hpmax = -1;
                        char code[96], name[80] = "";
                        if (*(unsigned *)(chunk + k) != vt) continue;
                        holder = *(BYTE **)(chunk + k + 4);
                        if (!holder || IsBadReadPtr(holder, 16) || !(obj = *(BYTE **)(holder + 0xC)) || IsBadReadPtr(obj, 0x70)) continue;
                        found++;
                        d = sqrtf((*(float *)(obj + 0x60) - mp[0]) * (*(float *)(obj + 0x60) - mp[0]) +
                                  (*(float *)(obj + 0x64) - mp[1]) * (*(float *)(obj + 0x64) - mp[1]));
                        if (d > rad) continue;
                        close++;
                        cc = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDF9A8));
                        if (cc && !IsBadReadPtr(cc + 0x44, 4) && (hc = *(BYTE **)(cc + 0x44)) && !IsBadReadPtr(hc, 0x18)) { hp = *(float *)(hc + 0x10); hpmax = *(float *)(hc + 0x14); }
                        snprintf(code, sizeof code, "__out = tostring(GetEntityName('%llu'))", *(unsigned long long *)holder);
                        lua_eval(code, name, sizeof name);
                        logf_("npc %llu: %s pos (%.1f %.1f %.1f) dist %.1f hp %.0f/%.0f agent %p", *(unsigned long long *)holder, name,
                              *(float *)(obj + 0x60), *(float *)(obj + 0x64), *(float *)(obj + 0x68), d, hp, hpmax, ag);
                    }
                }
            }
            p = (BYTE *)mbi.BaseAddress + mbi.RegionSize;
        }
        logf_("npcs done: %d agents, %d within %.0f m", found, close, rad);
    } else if (strcmp(ln, "pawns") == 0) {
        /* pawns (read-only): every pawn net component (vtable RVA E1AE00) with its entity id, position, role bytes,
         * mementos, beautifier slots and current weapon - to compare a real MP remote player with our avatar */
        typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
        typedef void *(__fastcall *inv_t)(void *pawn);
        typedef void *(__attribute__((thiscall)) *cur_t)(void *inv);
        static BYTE chunk[0x10000];
        MEMORY_BASIC_INFORMATION mbi;
        BYTE *p = NULL;
        unsigned vt = (unsigned)(g_base + 0xE1AE00);
        int found = 0;
        while (VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi && found < 32) {
            if (mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) && (mbi.Protect & PAGE_READWRITE) && mbi.RegionSize < 0x20000000) {
                BYTE *rb = (BYTE *)mbi.BaseAddress, *rend = rb + mbi.RegionSize, *c;
                for (c = rb; c < rend && found < 32; c += sizeof chunk) {
                    size_t n = (size_t)(rend - c), k;
                    if (n > sizeof chunk) n = sizeof chunk;
                    if (!safe_read(c, chunk, n)) continue;
                    for (k = 0; k + 4 <= n && found < 32; k += 4) {
                        BYTE *comp = c + k, *holder, *obj, *bc, *pawn, *inv, *wc;
                        if (*(unsigned *)(chunk + k) != vt || IsBadReadPtr(comp, 0x190)) continue;
                        holder = *(BYTE **)(comp + 8);
                        if (!holder || IsBadReadPtr(holder, 16) || !(obj = *(BYTE **)(holder + 0xC)) || IsBadReadPtr(obj, 0xA4)) continue;
                        found++;
                        bc = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4));
                        pawn = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
                        inv = pawn ? ((inv_t)(g_base + 0x7E140))(pawn) : NULL;
                        wc = inv ? ((cur_t)(g_base + 0x127DA0))(inv) : NULL;
                        logf_("pawn %llu: comp %p pos (%.1f %.1f %.1f) +40 %u roles %u/%u/%u mementos %08x %08x %08x equip %08x wstate %08x | "
                              "beautifier main vt %08x base vt %08x | weapon %p", *(unsigned long long *)holder, comp,
                              *(float *)(obj + 0x60), *(float *)(obj + 0x64), *(float *)(obj + 0x68), *(unsigned *)(comp + 0x40),
                              *(unsigned *)(comp + 0x15C), *(unsigned *)(comp + 0x160), *(unsigned *)(comp + 0x164),
                              *(unsigned *)(comp + 0x168), *(unsigned *)(comp + 0x16C), *(unsigned *)(comp + 0x170),
                              *(unsigned *)(comp + 0x178), *(unsigned *)(comp + 0x184),
                              bc && *(void **)(bc + 0x28) ? **(unsigned **)(bc + 0x28) : 0, bc && *(void **)(bc + 0x2C) ? **(unsigned **)(bc + 0x2C) : 0, wc);
                    }
                }
            }
            p = (BYTE *)mbi.BaseAddress + mbi.RegionSize;
        }
        logf_("pawns done: %d", found);
    } else if (sscanf(ln, "watchd %llu", &id) == 1) {
        /* watchd <entity id> (observation): every frame, log changes of that pawn's ThirdParty memento state bytes
         * (+0x104 bit, +0x110 flag, +0x11C mode, +0x264 fire mode, +0x1A0) and of its DesiredData flags (pawn comp
         * +0x140: +4..+7, +0xA4) - how a real remote player's fire / stance arrive */
        g_wd_id = id; g_wd_n = 0;
        logf_("watchd: watching %llu", id);
    } else if (sscanf(ln, "evlog %llu", &id) == 1) {
        /* evlog <entity id> (observation): a private vtable copy for that pawn's base beautifier whose event slot
         * (vf+0x54) counts every event type it receives and logs each new type, then calls the original */
        typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
        void *holder = NULL;
        BYTE *obj = entity_obj(id, &holder), *bc, *bt;
        if (holder) (*(int *)((BYTE *)holder + 8))--;
        bc = obj ? ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4)) : NULL;
        bt = bc ? *(BYTE **)(bc + 0x2C) : NULL;
        if (!bt || IsBadReadPtr(*(void **)bt, sizeof g_ev_vt)) { logf_("evlog %llu: no base beautifier", id); return; }
        if (*(void ***)bt != g_ev_vt) {
            memcpy(g_ev_vt, *(void **)bt, sizeof g_ev_vt);
            g_ev_orig = g_ev_vt[0x54 / 4]; g_ev_vt[0x54 / 4] = (void *)ev_hook;
            *(void ***)bt = g_ev_vt;
        }
        logf_("evlog %llu: base beautifier %p hooked (fire-bullet type id %08x)", id, bt, *(unsigned *)(g_base + 0xFE15F8));
    } else if (sscanf(ln, "avmpflag %d", &n) == 1) {
        g_mf_on = n != 0;
        logf_("avmpflag: avatar main beautifier updates %s the MP flag", g_mf_on ? "with" : "without");
    } else if (strcmp(ln, "npcstat") == 0) {
        npc_stat();
    } else if (strncmp(ln, "npcsync ", 8) == 0) {
        float rad = 0;
        g_npc_role = strstr(ln, "host") ? 1 : strstr(ln, "join") ? 2 : 0;
        if (sscanf(ln + 8, "%*s %f", &rad) == 1 && rad > 0) g_npc_rad = rad;
        logf_("npcsync: %s (radius %.0f m)", g_npc_role == 1 ? "host (sending the NPCs around us)" : g_npc_role == 2 ? "join (NPCs follow the host)" : "off", g_npc_rad);
    } else if (strncmp(ln, "worldsync ", 10) == 0) {
        g_ws_role = strstr(ln + 10, "host") ? 1 : strstr(ln + 10, "join") ? 2 : 0;
        logf_("worldsync: %s", g_ws_role == 1 ? "host (sending time of day)" : g_ws_role == 2 ? "join (following the host's time)" : "off");
        if (g_ws_role) env_obj();
    } else if (sscanf(ln, "settod %f", &fx) == 1) {
        BYTE *env = env_obj();
        if (env) { *(float *)(env + 0x260) = fx; ((void (__attribute__((thiscall)) *)(void *))(g_base + 0x11AC10))(env);
                   ((void (__attribute__((thiscall)) *)(void *))(g_base + 0x11D450))(env); logf_("settod: time set to %.4f", fx); }
    } else if (sscanf(ln, "avkp %f", &fx) == 1) {
        g_av_kp = fx;
        logf_("avkp: avatar position-error gain %.2f%s", g_av_kp, g_av_kp > 0 ? "" : " (off: game velocity only)");
    } else if (strncmp(ln, "avfiremode ", 11) == 0) {
        g_av_directfire = strstr(ln + 11, "direct") ? 1 : strstr(ln + 11, "event") ? 2 : 0;
        logf_("avfiremode: %s", g_av_directfire == 1 ? "direct (weapon vf+0x80 + event 0x121ADE93)" : g_av_directfire == 2 ? "event only (0x121ADE93)" :
              "state (weapon graph from the replicated fire bit)");
    } else if (strncmp(ln, "lanfwd ", 7) == 0) {
        g_lanfwd = inet_addr(ln + 7);
        if (g_lanfwd == INADDR_NONE) g_lanfwd = 0;
        logf_("lanfwd: broadcasts also go to %s", g_lanfwd ? ln + 7 : "(off)");
    } else if (strncmp(ln, "dumpd ", 6) == 0) {
        int secs = 60;
        g_dd_id = strtoull(ln + 6, NULL, 10);
        { const char *sp = strchr(ln + 6, ' '); if (sp) secs = atoi(sp + 1); }
        g_dd_until = GetTickCount() + secs * 1000u;
        logf_("dumpd: NPC %llu for %d s", g_dd_id, secs);
    } else if (sscanf(ln, "mapyaw %f", &fx) == 1) {
        g_mk_yaw = fx * 3.14159265f / 180.0f;
        logf_("mapyaw: %.1f degrees", fx);
    } else if (strncmp(ln, "maparch ", 8) == 0) {
        if (sscanf(ln + 8, "%95s", g_mk_arch) == 1 && !strchr(g_mk_arch, '\'')) g_mk_respawn = 1;
        logf_("maparch: %s", g_mk_arch);
    } else if (sscanf(ln, "mapdbg %f %f", &fx, &fy) == 2) {
        g_mk_dbg[0] = fx; g_mk_dbg[1] = fy;
        logf_("mapdbg: %.3f %.3f", fx, fy);
    } else if (strncmp(ln, "mapsign ", 8) == 0) {
        g_mk_sign = atoi(ln + 8) < 0 ? -1 : atoi(ln + 8) > 0 ? 1 : 0;   /* 0: same heading as ours (test) */
        logf_("mapsign: %d", g_mk_sign);
    } else if (strncmp(ln, "notice ", 7) == 0) {
        /* notice <UTF-8 text>: show it on screen (test) */
        wchar_t w[160];
        if (MultiByteToWideChar(CP_UTF8, 0, ln + 7, -1, w, 160)) { w[159] = 0; notice_w(w); }
        logf_("notice: %s", ln + 7);
    } else if (sscanf(ln, "beside %63s %f %f", g_beside, &fx, &fy) == 3) {
        beside_cmd(g_beside, fx, fy);
    } else if (sscanf(ln, "voicelog %d", &n) == 1) {
        g_voicelog = n; logf_("voicelog %d", n);
    } else if (sscanf(ln, "voice %d", &n) == 1) {
        g_voice = n; logf_("voice %d", n);
    } else if (strncmp(ln, "downed ", 7) == 0) {
        dn_set(atoi(ln + 7));
    } else if (sscanf(ln, "syringes %d", &n) == 1) {
        int *sy = dn_syringes(); logf_("syringes: %d -> %d", sy ? *sy : -1, n); if (sy) *sy = n;
    } else if (strncmp(ln, "hurtme ", 7) == 0) {
        dn_hurtme(atoi(ln + 7));
    } else if (strncmp(ln, "vkey ", 5) == 0) {
        unsigned key = 0; int ms = 80;
        sscanf(ln + 5, "%x %d", &key, &ms); vkey_cmd(key, ms);
    } else if (strcmp(ln, "menuquit") == 0) {
        /* menuquit: leave for the main menu like the console's quitToMainMenu (test) */
        quit_to_menu("menuquit command");
    } else if (strcmp(ln, "rldsend") == 0) {
        /* rldsend (host): send the reload message for the save we read last, as after a load (test) */
        g_rld_force = 1;
        logf_("rldsend: reload message for %ls requested", g_sav_last);
    } else if (strncmp(ln, "savegame", 8) == 0) {
        /* the pause menu's save button: FUN_10735f20(char), a method of the menu page (vtable slot at RVA E9E104) that
         * takes its context from the game's globals and returns with RET 4; 0 saves as "quicksave.<n>", the game names
         * the file (random number). Runs on the main thread like the button. */
        int arg = atoi(ln + 8);
        logf_("savegame: calling the menu's save (%d)", arg);
        ((void (__stdcall *)(char))(g_base + 0x735F20))((char)arg);
        logf_("savegame: returned");
    } else if (strncmp(ln, "npcrespawn ", 11) == 0) {
        g_npcrespawn = atoi(ln + 11) != 0;
        logf_("npcrespawn: %s", g_npcrespawn ? "on" : "off");
    } else if (strncmp(ln, "npcanim ", 8) == 0) {
        g_npcanim = atoi(ln + 8);
        logf_("npcanim %d: NPC animation graph inputs %s", g_npcanim, g_npcanim == 2 ? "all follow the host" : g_npcanim ? "follow the host" : "are the puppets' own");
    } else if (strncmp(ln, "npcev ", 6) == 0) {
        g_npcev_left = atoi(ln + 6);
        logf_("npcev: logging the next %d events on synced NPCs", g_npcev_left);
    } else if (strncmp(ln, "hitsync ", 8) == 0) {
        g_hitsync = atoi(ln + 8) != 0;
        logf_("hitsync: %s", g_hitsync ? "on (the shooter's window decides hits between players)" : "off (the avatar's replayed shots hurt us)");
    } else if (strncmp(ln, "stimlog", 7) == 0) {
        unsigned long long sid = strtoull(ln + 7, NULL, 10);
        g_st_verbose = 1;
        if (strstr(ln, "avatar")) stim_install(g_av_id, 0);
        else if (strstr(ln, "me") || !sid) stim_install(g_net_id, 1);
        else stim_install(sid, 0);
    } else if (strncmp(ln, "xhook", 5) == 0) {
        /* xhook [avatar | <entity id>]: hook the shot method of the current weapon object X of our player (default), the
         * avatar, or any pawn entity (e.g. a remote MP player) */
        typedef void *(__fastcall *inv_t)(void *pawn);
        typedef void *(__attribute__((thiscall)) *cur_t)(void *inv);
        typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
        void *holder = NULL, *pawn, *inv, *wc;
        unsigned long long xid = strstr(ln, "avatar") ? g_av_id : strtoull(ln + 5, NULL, 10) ? strtoull(ln + 5, NULL, 10) : g_net_id;
        BYTE *obj = entity_obj(xid, &holder), *x;
        if (holder) (*(int *)((BYTE *)holder + 8))--;
        pawn = obj ? ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C)) : NULL;
        inv = pawn ? ((inv_t)(g_base + 0x7E140))(pawn) : NULL;
        wc = inv ? ((cur_t)(g_base + 0x127DA0))(inv) : NULL;
        x = wc ? *(BYTE **)(*(BYTE **)((BYTE *)wc + 0x24) + 0x54) : NULL;
        if (!x || IsBadReadPtr(*(void **)x, sizeof g_xh_vt)) { logf_("xhook: no weapon object (weapon %p)", wc); return; }
        if (*(void ***)x != g_xh_vt) {
            memcpy(g_xh_vt, *(void **)x, sizeof g_xh_vt);
            g_xh_orig = g_xh_vt[0x20 / 4];
            g_xh_vt[0x20 / 4] = (void *)xshot_hook;
            *(void ***)x = g_xh_vt; g_xh_obj = x; g_xh_n = 0;
        }
        logf_("xhook: weapon %p object %p, original shot slot %p", wc, x, g_xh_orig);
    } else if (strcmp(ln, "avdraw") == 0) {
        /* avdraw: draw the avatar's weapon like the Lua DrawWeapon handler (FUN_109f8460) does for the local player:
         * inventory mode FUN_10125f40 == 1 and no current weapon -> FUN_10129d90 (pending?) or FUN_1012b310 (select),
         * then event 0x2A47E3A3 to the pawn (vf+0x78 -> FUN_1029da10) */
        typedef void *(__fastcall *inv_t)(void *pawn);
        typedef int (__attribute__((thiscall)) *iget_t)(void *inv);
        typedef char (__attribute__((thiscall)) *sel_t)(void *inv);
        typedef void *(__attribute__((thiscall)) *tags_t)(void *pawn);
        typedef void (__attribute__((thiscall)) *ev_t)(void *tags, unsigned ev);
        typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
        void *holder = NULL, *pawn, *inv, *tags;
        BYTE *obj = g_av_id ? entity_obj(g_av_id, &holder) : NULL;
        int mode, cur, pend = -1;
        char ok = 0;
        if (holder) (*(int *)((BYTE *)holder + 8))--;
        pawn = obj ? ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C)) : NULL;
        inv = pawn ? ((inv_t)(g_base + 0x7E140))(pawn) : NULL;
        if (!inv) { logf_("avdraw: no avatar inventory"); return; }
        mode = ((iget_t)(g_base + 0x125F40))(inv);
        cur = ((iget_t)(g_base + 0x127DA0))(inv);
        if (mode == 1 && !cur) {
            pend = ((iget_t)(g_base + 0x129D90))(inv);
            ok = pend ? 1 : ((sel_t)(g_base + 0x12B310))(inv);
        }
        if (ok) {
            tags = ((tags_t)(*(void ***)pawn)[0x78 / 4])(pawn);
            if (tags) ((ev_t)(g_base + 0x29DA10))(tags, 0x2A47E3A3u);
        }
        logf_("avdraw: inventory %p mode %d current %08x pending %08x select %d -> current now %08x", inv, mode, cur, pend, ok,
              ((iget_t)(g_base + 0x127DA0))(inv));
    } else if (sscanf(ln, "npslot %lx %lx %lx %lx", &a, &pv, &k0, &k1) == 4) {
        /* npslot <slot +28|+2C> <k0> <profile> <pose> (hex, ffffffff = none): put that repository beautifier in a slot of
         * the NetPlayer avatar */
        void *holder = NULL;
        BYTE *obj = g_av_id ? entity_obj(g_av_id, &holder) : NULL;
        unsigned k2 = 0xFFFFFFFFu;
        if (holder) (*(int *)((BYTE *)holder + 8))--;
        sscanf(ln, "npslot %*x %*x %*x %x", &k2);
        if (!obj) logf_("npslot: no avatar");
        else np_slot(obj, (int)a, (unsigned)pv, (unsigned)k0, k2);
    } else if (sscanf(ln, "beautprof %llu %lx", &id, &a) == 2) {
        /* beautprof <id> <profile hash>: set the pawn's beautifier profile (FUN_100e97c0: the repository then picks the
         * main beautifier for {k0, profile, pose}); e.g. 1b80e486 vehicle, c83da229 vehiclepassenger, standard */
        void *holder = NULL, *bc;
        BYTE *obj = entity_obj(id, &holder);
        unsigned h = (unsigned)a;
        if (holder) (*(int *)((BYTE *)holder + 8))--;
        bc = obj ? ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4)) : NULL;
        if (!bc) { logf_("beautprof: no beautifier component"); return; }
        ((void (__attribute__((thiscall)) *)(void *, unsigned *))(g_base + 0xE97C0))(bc, &h);
        logf_("beautprof %llu %08x: main %p (vt %08x) base %p (vt %08x)", id, h, *(void **)((BYTE *)bc + 0x28),
              *(void **)((BYTE *)bc + 0x28) ? **(unsigned **)((BYTE *)bc + 0x28) : 0, *(void **)((BYTE *)bc + 0x2C),
              *(void **)((BYTE *)bc + 0x2C) ? **(unsigned **)((BYTE *)bc + 0x2C) : 0);
    } else if (strncmp(ln, "skin ", 5) == 0) {
        char nm[40] = "";
        sscanf(ln + 5, "%39s", nm); skin_set(nm);
    } else if (strncmp(ln, "avmode", 6) == 0) {
        /* avmode np [archetype] [yaw offset] [offset x] [offset y] | avmode body: how the network avatar is shown */
        char arch[96] = "";
        float yo = 0, ox = 0, oy = 0;
        if (strncmp(ln + 6, " np", 3) == 0) {
            if (sscanf(ln + 9, "%95s %f %f %f", arch, &yo, &ox, &oy) >= 1 && arch[0]) strcpy(g_av_arch, arch);
            g_av_yawoff = yo; g_av_off[0] = ox; g_av_off[1] = oy;
            g_av_np = 1;
        } else g_av_np = 0;
        if (g_av_id) av_remove();
        logf_("avmode: %s (archetype %s, yaw offset %.1f, test offset %.2f %.2f)", g_av_np ? "netplayer" : "body", g_av_arch, g_av_yawoff, g_av_off[0], g_av_off[1]);
    } else if (sscanf(ln, "getcomp %llu %lx", &id, &a) == 2) {
        /* getcomp <entity id> <type key rva>: find a component by type (FUN_104e2cc0) and log its address, the object
         * at +0x44 and the first 0x60 bytes of both (e.g. key FDF9A8 = CCountersComponentGO) */
        typedef void *(__attribute__((thiscall)) *gc_t)(void *ent, void *key);
        void *holder = NULL;
        BYTE *obj = entity_obj(id, &holder), *c, *sub;
        int k;
        if (holder) (*(int *)((BYTE *)holder + 8))--;
        if (!obj) { logf_("getcomp %llu: no entity", id); return; }
        c = ((gc_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + a));
        logf_("getcomp %llu %lx: component %p", id, a, c);
        if (!c || IsBadReadPtr(c, 0x60)) return;
        for (k = 0; k < 0x60; k += 16) logf_("  comp+%02x: %08x %08x %08x %08x", k, *(unsigned *)(c + k), *(unsigned *)(c + k + 4), *(unsigned *)(c + k + 8), *(unsigned *)(c + k + 12));
        sub = *(BYTE **)(c + 0x44);
        if (!sub || IsBadReadPtr(sub, 0x60)) return;
        for (k = 0; k < 0x60; k += 16) logf_("  sub+%02x: %08x %08x %08x %08x", k, *(unsigned *)(sub + k), *(unsigned *)(sub + k + 4), *(unsigned *)(sub + k + 8), *(unsigned *)(sub + k + 12));
    } else if (sscanf(ln, "deplist %llu", &id) == 1) {
        /* deplist <entity id>: the resources the entity's CDynamicDeploadComponent (key FDFC14) holds ([[ai]]) */
        void *holder = NULL;
        BYTE *obj = entity_obj(id, &holder);
        if (holder) (*(int *)((BYTE *)holder + 8))--;
        if (!obj) { logf_("deplist %llu: no entity", id); return; }
        dep_log(id, obj);
    } else if (sscanf(ln, "tpbuild %lx", &a) == 1) {
        /* tpbuild <component address>: give a not-started pawn net component only the ThirdParty pieces that the
         * NetPlayer beautifier reads (remote flag, started flag, +0x164 = 1, ThirdParty memento at +0x170) */
        typedef void *(*factory_t)(void);
        BYTE *comp = (BYTE *)a;
        void *mem;
        if (IsBadWritePtr(comp, 0x190) || *(unsigned *)comp != (unsigned)(g_base + 0xE1AE00)) { logf_("tpbuild: %lx is not a pawn net component", a); return; }
        if (comp[0x44]) { logf_("tpbuild: %p already started", comp); return; }
        mem = ((factory_t)(g_base + 0x40110))();
        if (!mem) { logf_("tpbuild: memento factory returned null"); return; }
        *(unsigned *)(comp + 0x40) = 1;
        comp[0x44] = 1;
        *(unsigned *)(comp + 0x164) = 1;
        *(void **)(comp + 0x170) = mem;
        logf_("tpbuild %p: memento %p (vtable %08x), +164 = 1, started", comp, mem, *(unsigned *)mem);
    } else if (sscanf(ln, "tppos %lx %lx %f %f %f", &a, &pv, &fx, &fy, &fz) == 5) {
        /* tppos <memento> <block offset> <x> <y> <z>: write a position into a ThirdParty memento in the quantized form
         * FUN_100a5040 reads (per axis: cell*4 + frac*scale/(2^bits-1); frac at +14/+28/+3C, bits at +1C/+30/+44, cell at
         * +50/+5C/+68 from the block), keeping the bit counts the memento constructor chose; marks the fields dirty */
        static const unsigned fo[3] = { 0x14, 0x28, 0x3C }, bo[3] = { 0x1C, 0x30, 0x44 }, co[3] = { 0x50, 0x5C, 0x68 };
        static const unsigned dirty[6] = { 0x10, 0x24, 0x38, 0x4C, 0x58, 0x64 };
        BYTE *blk = (BYTE *)a + pv;
        float v[3], scale = *(float *)(g_base + 0xE98754);
        int k;
        v[0] = fx; v[1] = fy; v[2] = fz;
        if (IsBadWritePtr(blk, 0x70)) { logf_("tppos: %p not writable", blk); return; }
        for (k = 0; k < 3; k++) {
            unsigned bits = *(unsigned *)(blk + bo[k]), maxv;
            int cell = (int)floorf(v[k] / 4.0f);
            float rem = v[k] - cell * 4.0f;
            if (bits == 0 || bits > 31) { logf_("tppos: axis %d has %u bits, not writing", k, bits); return; }
            maxv = (1u << bits) - 1;
            *(int *)(blk + co[k]) = cell;
            *(int *)(blk + fo[k]) = (int)(rem / scale * maxv + 0.5f);
        }
        for (k = 0; k < 6; k++) blk[dirty[k]] = 1;
        logf_("tppos %p+%lx: scale %.3f, bits %u %u %u, cells %d %d %d, fracs %d %d %d", (void *)a, pv, scale,
              *(unsigned *)(blk + 0x1C), *(unsigned *)(blk + 0x30), *(unsigned *)(blk + 0x44),
              *(int *)(blk + 0x50), *(int *)(blk + 0x5C), *(int *)(blk + 0x68),
              *(int *)(blk + 0x14), *(int *)(blk + 0x28), *(int *)(blk + 0x3C));
    } else if (strncmp(ln, "tpvec ", 6) == 0) {
        /* tpvec <memento> <block offset> <scale rva> <n> <v0> [v1 [v2]]: write n quantized floats (frac at block+8+0x14*i,
         * bits at block+0x10+0x14*i, dirty at block+4+0x14*i; value = frac*scale/(2^bits-1)) ??? velocity block 0x70 with
         * scale RVA ED9D34, aim angles block 0xAC / 0xD4 with scale RVA E11D38 */
        unsigned long mb, off, srva;
        int n = 0, k;
        float vv[3] = { 0, 0, 0 }, scale;
        BYTE *blk;
        if (sscanf(ln + 6, "%lx %lx %lx %d %f %f %f", &mb, &off, &srva, &n, &vv[0], &vv[1], &vv[2]) < 5 || n < 1 || n > 3) { logf_("tpvec: bad args"); return; }
        blk = (BYTE *)mb + off;
        scale = *(float *)(g_base + srva);
        if (IsBadWritePtr(blk, 0x40) || scale == 0.0f) { logf_("tpvec: bad block %p or scale %f", blk, scale); return; }
        for (k = 0; k < n; k++) {
            BYTE *f = blk + 0x14 * k;
            unsigned bits = *(unsigned *)(f + 0x10);
            if (bits == 0 || bits > 31) { logf_("tpvec: field %d has %u bits, not writing", k, bits); return; }
            *(int *)(f + 8) = (int)lrintf(vv[k] / scale * (float)((1u << bits) - 1));
            f[4] = 1;
        }
        logf_("tpvec %p+%lx: scale %.4f, n %d, values %.3f %.3f %.3f -> %d %d %d", (void *)mb, off, scale, n, vv[0], vv[1], vv[2],
              *(int *)(blk + 8), n > 1 ? *(int *)(blk + 0x1C) : 0, n > 2 ? *(int *)(blk + 0x30) : 0);
    } else if (sscanf(ln, "beautnet %llu", &id) == 1) {
        /* beautnet <entity id>: replace the pawn's BASE beautifier (CPawnBeautifierComponent +0x2C) with a clone of the
         * repository prototype for {network, -, -} (CPawnBeautifierNetPlayer), the way FUN_100e9380 installs one */
        typedef void *(__attribute__((thiscall)) *getcomp_t)(void *ent, void *key);
        typedef void *(*getrepo_t)(void);
        typedef void *(__attribute__((thiscall)) *find_t)(void *repo, unsigned *key);
        typedef void (__attribute__((thiscall)) *vf0_t)(void *self);
        typedef void (__attribute__((thiscall)) *vfdel_t)(void *self, int flags);
        typedef void *(__attribute__((thiscall)) *vfclone_t)(void *self);
        typedef void (__attribute__((thiscall)) *vfbind_t)(void *self, void *pawn, void *bcomp);
        void **pm = (void **)(g_base + RVA_ENTMGR_PTR);
        void *holder = NULL, *bc, *pawn, *repo, *proto, *old, *nb;
        unsigned key[3];
        BYTE *obj;
        if (IsBadReadPtr(pm, 4) || !*pm) { logf_("beautnet: entity manager null"); return; }
        ((getent_t)(g_base + RVA_GETENTITY))(*pm, &holder, (unsigned)id, (unsigned)(id >> 32));
        if (!holder || IsBadReadPtr(holder, 16) || !*(void **)((BYTE *)holder + 0xC)) { logf_("beautnet %llu: no entity", id); return; }
        obj = *(BYTE **)((BYTE *)holder + 0xC);
        bc = ((getcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4));
        pawn = ((getcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
        repo = ((getrepo_t)(g_base + 0xD4710))();
        if (!bc || !pawn || !repo) { logf_("beautnet: beautifier comp %p, pawn %p, repository %p", bc, pawn, repo); return; }
        key[0] = 0x608487bc; key[1] = key[2] = *(unsigned *)(g_base + 0xE2C55C);
        proto = ((find_t)(g_base + 0xD3DB0))(repo, key);
        old = *(void **)((BYTE *)bc + 0x2C);
        logf_("beautnet %llu: comp %p (main %p, base %p, key %08x %08x %08x), pawn %p, network proto %p",
              id, bc, *(void **)((BYTE *)bc + 0x28), old, *(unsigned *)((BYTE *)bc + 0x1C), *(unsigned *)((BYTE *)bc + 0x20),
              *(unsigned *)((BYTE *)bc + 0x24), pawn, proto);
        if (!proto) return;
        if (old) {
            ((vf0_t)(*(void ***)old)[0x88 / 4])(old);
            ((vfdel_t)(*(void ***)old)[0])(old, 1);
        }
        nb = ((vfclone_t)(*(void ***)proto)[0x78 / 4])(proto);
        *(void **)((BYTE *)bc + 0x2C) = nb;
        if (nb) {
            ((vfbind_t)(*(void ***)nb)[0x8C / 4])(nb, pawn, bc);
            ((vf0_t)(*(void ***)nb)[0x84 / 4])(nb);
        }
        logf_("beautnet %llu: base beautifier now %p (vtable %08x)", id, nb, nb ? *(unsigned *)nb : 0);
    } else if (sscanf(ln, "findbody %llu", &id) == 1) {
        find_body(id, &g_body, &g_bodymat, NULL);
    } else if (strncmp(ln, "posb", 4) == 0) {
        if (!g_bodymat || IsBadReadPtr(g_bodymat, 0x40) || *(unsigned *)g_body != (unsigned)(g_base + RVA_BODY_VTABLE)) logf_("posb: no valid cached body");
        else logf_("posb: %.3f %.3f %.3f", *(float *)(g_bodymat + 0x30), *(float *)(g_bodymat + 0x34), *(float *)(g_bodymat + 0x38));
    } else if (sscanf(ln, "tpb %f %f %f", &fx, &fy, &fz) == 3) {
        if (!g_bodymat || IsBadWritePtr(g_bodymat, 0x40) || *(unsigned *)g_body != (unsigned)(g_base + RVA_BODY_VTABLE)) logf_("tpb: no valid cached body");
        else {
            *(float *)(g_bodymat + 0x30) = fx; *(float *)(g_bodymat + 0x34) = fy; *(float *)(g_bodymat + 0x38) = fz;
            logf_("tpb: wrote %.3f %.3f %.3f", fx, fy, fz);
        }
    } else if (strncmp(ln, "follow ", 7) == 0 || strncmp(ln, "tp ", 3) == 0) {
        int tp = ln[0] == 't';
        char *c = (char *)ln + (tp ? 3 : 7);
        void *holder = NULL;
        BYTE *obj, *cur;
        unsigned long long eid = strtoull(c, &c, 10);
        float v[3] = { 0, 0, 0 };
        int nv = 0, ok = 1;
        unsigned long offs[12];
        int no = 0, k;
        if (tp) { for (nv = 0; nv < 3; nv++) v[nv] = strtof(c, &c); }
        while (*c && no < 12) { char *e; unsigned long o = strtoul(c, &e, 16); if (e == c) break; offs[no++] = o; c = e; }
        obj = entity_obj(eid, &holder);
        cur = obj;
        for (k = 0; k < no && cur && ok; k++) {
            if (IsBadReadPtr(cur + offs[k], 4)) { ok = 0; break; }
            cur = *(BYTE **)(cur + offs[k]);
        }
        if (!cur || !ok || IsBadReadPtr(cur, 0x40)) logf_("%s %llu: chain broken at step %d", tp ? "tp" : "follow", eid, k);
        else if (tp) {
            *(float *)(cur + 0x30) = v[0]; *(float *)(cur + 0x34) = v[1]; *(float *)(cur + 0x38) = v[2];
            logf_("tp %llu: wrote %.3f %.3f %.3f at %p+0x30", eid, v[0], v[1], v[2], cur);
        } else {
            float *f = (float *)(cur + 0x30);
            logf_("follow %llu: end %p pos %.3f %.3f %.3f (entity %.3f %.3f %.3f)", eid, cur, f[0], f[1], f[2], *(float *)(obj + 0x60), *(float *)(obj + 0x64), *(float *)(obj + 0x68));
        }
        if (holder) (*(int *)((BYTE *)holder + 8))--;
    } else if (sscanf(ln, "scan %f %f", &fx, &fy) == 2) {
        MEMORY_BASIC_INFORMATION mbi;
        BYTE *p = NULL;
        int found = 0;
        logf_("scan for x=%.3f y=%.3f", fx, fy);
        while (VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi) {
            if (mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) && mbi.RegionSize < 0x20000000) {
                BYTE *q = (BYTE *)mbi.BaseAddress;
                BYTE *end = q + mbi.RegionSize - 24;
                for (; q < end; q += 4) {
                    if (fabsf(*(float *)q - fx) < 0.01f) {
                        int k;
                        for (k = 4; k <= 16; k += 4) {
                            if (fabsf(*(float *)(q + k) - fy) < 0.01f) {
                                logf_("SCAN %p y@+%d z=%.3f %s", q, k, *(float *)(q + 8), (mbi.Protect & (PAGE_READWRITE | PAGE_EXECUTE_READWRITE)) ? "rw" : "ro");
                                found++;
                                break;
                            }
                        }
                    }
                }
            }
            p = (BYTE *)mbi.BaseAddress + mbi.RegionSize;
            if (found > 2000) break;
        }
        logf_("scan done, %d hits", found);
    } else if (sscanf(ln, "pokef %lx %f", &a, &fx) == 2) {
        if (IsBadWritePtr((void *)a, 4)) logf_("pokef %lx: not writable", a);
        else { *(float *)a = fx; logf_("pokef %lx = %.3f", a, fx); }
    } else if (sscanf(ln, "hold %llu %f %f %f", &id, &fx, &fy, &fz) == 4) {
        g_hold_id = id; g_hold_pos[0] = fx; g_hold_pos[1] = fy; g_hold_pos[2] = fz; g_hold_ticks = 0; g_hold = 1;
        logf_("hold on: %llu -> %.3f %.3f %.3f", id, fx, fy, fz);
    } else if (strncmp(ln, "unhold", 6) == 0) {
        g_hold = 0;
        logf_("hold off after %lu ticks", g_hold_ticks);
    } else if (sscanf(ln, "poke %lx %lx", &a, &pv) == 2) {
        if (IsBadWritePtr((void *)a, 4)) logf_("poke %lx: not writable", a);
        else { *(unsigned long *)a = pv; logf_("poke %lx = %08lx", a, pv); }
    } else if (sscanf(ln, "vehme %llu", &id) == 1) {
        /* vehme <pawn id>: the vehicle the pawn sits in (blackboard CurrentVehicleID) and the one it asked for */
        logf_("vehme %llu: current %llx, target %llx", id, pawn_bb_u64(id, 0xFD1BA782u), pawn_bb_u64(id, 0x1BAA9B71u));
    } else if (sscanf(ln, "vehseat %llu %llu %d", &id, &k0x, &n) == 3 || sscanf(ln, "vehexit %llu %llu", &id, &k0x) == 2) {
        /* vehseat <pawn> <vehicle> <seat index | -1 = engine picks>; vehexit <pawn> <vehicle> */
        BYTE *im = veh_impl(k0x), *pw = pawn_comp_of(id);
        int ex = ln[3] == 'e';
        if (!im || !pw) { logf_("%s: vehicle impl %p pawn %p", ex ? "vehexit" : "vehseat", im, pw); return; }
        if (!ex && n >= (int)*(unsigned *)(im + 0x10)) { logf_("vehseat: seat %d of %u", n, *(unsigned *)(im + 0x10)); return; }
        logf_("%s %llu %llu %d: call ok %d, seat now %d, pawn current vehicle %llx", ex ? "vehexit" : "vehseat", id, k0x, n,
              veh_seat_call(ex ? 2 : n < 0 ? 0 : 1, im, n, pw), veh_seat_of(im, id), pawn_bb_u64(id, 0xFD1BA782u));
    } else if (sscanf(ln, "siglog %d", &n) == 1) {
        /* siglog 0|1|2|3: log state signals of our player and the avatar (2 also other pawns, first 400; 3 all) */
        g_siglog = n; logf_("siglog %d", n);
    } else if (strcmp(ln, "plyadd") == 0) {
        ply_add();
    } else if (strcmp(ln, "plydel") == 0) {
        ply_del("command");
    } else if (strcmp(ln, "plyshow") == 0) {
        ply_show();
    } else if (sscanf(ln, "plyfind %d", &n) == 1) {
        /* plyfind 1: FUN_104f3430 (player of an entity id) answers our fake player for the avatar */
        ply_install(); g_plyfind = n; logf_("plyfind %d", n);
    } else if (sscanf(ln, "plylog %d", &n) == 1) {
        ply_install(); g_plylog = n; logf_("plylog %d", n);
    } else if (strcmp(ln, "plycallers") == 0) {
        ply_install(); ply_callers();
    } else if (sscanf(ln, "nsgsync %d", &n) == 1) {
        g_nsgsync = n; logf_("nsgsync %d", n);
    } else if (sscanf(ln, "nmssync %d", &n) == 1) {
        g_nmssync = n; logf_("nmssync %d (sent %u, got %u, set %u, guard skips %ld; ndp sent %u, got %u, added %u, removed %u)", n, g_nms_tx, g_nms_rx,
              g_nms_set, g_ms_skips, g_ndp_tx, g_ndp_rx, g_ndp_add, g_ndp_del);
    } else if (sscanf(ln, "mountstate %d", &n) == 1) {
        g_mountstate = n; logf_("mountstate %d", n);
    } else if (sscanf(ln, "mountprof %d", &n) == 1) {
        g_mountprof = n; logf_("mountprof %d", n);
    } else if (sscanf(ln, "npcsigdrop %d", &n) == 1) {
        g_npcsigdrop = n; logf_("npcsigdrop %d (%u dropped)", n, g_npcsigdropped);
    } else if (sscanf(ln, "npcflag %d", &n) == 1) {
        g_npcflag = n; logf_("npcflag %d", n);
    } else if (sscanf(ln, "wbp %d", &n) == 1) {
        wbp_start(n);
    } else if (sscanf(ln, "reinfblock %d", &n) == 1) {
        g_reinfblock = n; logf_("reinfblock %d", n);
    } else if (sscanf(ln, "npcinterp %d", &n) == 1) {
        g_npcinterp = n; logf_("npcinterp %d", n);
    } else if (sscanf(ln, "npcnofire %d", &n) == 1) {
        g_npcnofire = n; logf_("npcnofire %d", n);
    } else if (sscanf(ln, "npcfirevar %d", &n) == 1) {
        g_npcfirevar = n; logf_("npcfirevar %d", n);
    } else if (sscanf(ln, "npcbullets %d", &n) == 1) {
        g_npcbullets = n; logf_("npcbullets %d", n);
    } else if (sscanf(ln, "npcfire %d", &n) == 1) {
        g_npcfire = n; logf_("npcfire %d", n);
    } else if (sscanf(ln, "hplock %llu", &id) == 1) {
        g_hplock = id; logf_("hplock %llu", id);
    } else if (sscanf(ln, "fpscap %d", &n) == 1) {
        g_fpscap = n; logf_("fpscap %d", n);
    } else if (sscanf(ln, "npcyaw %d", &n) == 1) {
        g_npcyaw = n; logf_("npcyaw %d", n);
    } else if (sscanf(ln, "spinlog %d", &n) == 1) {
        g_spinlog = n; logf_("spinlog %d", n);
    } else if (sscanf(ln, "avai %d", &n) == 1) {
        g_avai = n; g_avai_missing = 0; logf_("avai %d (next avatar spawn)", n);
    } else if (sscanf(ln, "mislog %d", &n) == 1) {
        g_mislog = n; logf_("mislog %d", n);
    } else if (sscanf(ln, "missync %d", &n) == 1) {
        g_missync = n; logf_("missync %d", n);
    } else if (sscanf(ln, "misdia %d", &n) == 1) {      /* find or spend diamonds with the game's own functions */
        int *w = mis_wallet(), old = w ? *w : 0;
        if (w) ((void (__attribute__((thiscall)) *)(void *, int))(g_base + (n < 0 ? 0x66B760 : 0x66B660)))(w - 4, n < 0 ? -n : n);
        logf_("misdia %d: %d -> %d", n, old, w ? *w : -1);
    } else if (!strncmp(ln, "misdump", 7)) {
        mis_dump();
    } else if (sscanf(ln, "cflog %d", &n) == 1) {
        g_cflog = n; logf_("cflog %d", n);
    } else if (sscanf(ln, "agentlist %d", &n) == 1) {
        if (n == 2) g_agentcmp = 1; else { g_agentlist = n; logf_("agentlist %d", n); }

    } else if (sscanf(ln, "scanms %d", &n) == 1) {
        g_scanms = n; logf_("scanms %d", n);
    } else if (sscanf(ln, "bridge %d", &n) == 1) {
        br_start(n);
    } else if (sscanf(ln, "acstream %d", &n) == 1) {
        g_acstream = n; if (!n && g_acf) { fclose(g_acf); g_acf = NULL; } logf_("acstream %d", n);
    } else if (sscanf(ln, "perf %d", &n) == 1) {
        g_perf = n; logf_("perf %d", n);
    } else if (!strncmp(ln, "tgtwhy", 6)) {
        tgt_why();
    } else if (sscanf(ln, "hpwbp %d", &n) == 1) {
        /* RE: hardware write breakpoint on our player's health (health component +0x10): who lowers it */
        void *hd = NULL; BYTE *me = g_net_id ? entity_obj(g_net_id, &hd) : NULL, *cc, *hc;
        typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        cc = me ? ((gcomp_t)(g_base + 0x4E2CC0))(me, (void *)(g_base + 0xFDF9A8)) : NULL;
        hc = cc && !IsBadReadPtr(cc + 0x44, 4) ? *(BYTE **)(cc + 0x44) : NULL;
        if (hc) { g_wbp_hits = 0; g_wbp_read = 0; g_wbp_max = n > 64 ? 64 : n; logf_("hpwbp: health at %p", hc + 0x10); wbp_set((DWORD)(hc + 0x10)); }
        else logf_("hpwbp: no health component");
    } else if (sscanf(ln, "colllog %d", &n) == 1) {
        g_colllog = n; logf_("colllog %d", n);
    } else if (sscanf(ln, "pdmglog %d", &n) == 1) {
        g_pdmglog = n; logf_("pdmglog %d", n);
    } else if (sscanf(ln, "pvpimpact %d", &n) == 1) {
        g_pvpimpact = n; logf_("pvpimpact %d", n);
    } else if (sscanf(ln, "pupdmg %d", &n) == 1) {
        g_pupdmg = n; logf_("pupdmg %d", n);
    } else if (sscanf(ln, "tgtav %d", &n) == 1) {
        g_tgtav = n; logf_("tgtav %d", n);
    } else if (sscanf(ln, "tgtwbp %d", &n) == 1) {
        tgt_wbp(n);
    } else if (!strncmp(ln, "tgtswap", 7)) {
        logf_("tgtswap: %d threat entries now point at the avatar", tgt_swap());
    } else if (!strncmp(ln, "tgtscan", 7)) {
        tgt_scan();
    } else if (sscanf(ln, "threat %d", &n) == 1) {
        logf_("threat: combat event with the avatar as threat posted to %d NPCs within %d m", threat_post((float)n), n);
    } else if (!strncmp(ln, "almsend", 7)) {
        g_alm_force = 1; logf_("almsend: ALM1 on the next tick (test)");
    } else if (sscanf(ln, "almsync %d", &n) == 1) {
        g_almsync = n; logf_("almsync %d", n);
    } else if (sscanf(ln, "cfav %d", &n) == 1) {
        g_cfav = n; logf_("cfav %d", n);
    } else if (!strncmp(ln, "cfdump", 6)) {
        /* research: the player's agent (global [D+1652108]) and the avatar's agent, 0xA00 bytes each, to diff a
         * ceasefire violation */
        typedef void *(__attribute__((thiscall)) *gc_t)(void *ent, void *key);
        BYTE *pa = *(BYTE **)(g_base + 0x1652108), *aa = NULL;
        void *hd = NULL;
        BYTE *o = g_av_id ? entity_obj(g_av_id, &hd) : NULL, *c;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (o && (c = ((gc_t)(g_base + 0x4E2CC0))(o, (void *)(g_base + 0xFE4090)))) aa = *(BYTE **)(c + 0x14);
        logf_("cfdump player agent %p", pa);
        if (pa && !IsBadReadPtr(pa, 0xA00)) hexdump_(pa, 0xA00);
        logf_("cfdump avatar agent %p", aa);
        if (aa && !IsBadReadPtr(aa, 0xA00)) hexdump_(aa, 0xA00);
        logf_("cfdump end");
    } else if (sscanf(ln, "npchitsrc %d", &n) == 1) {
        g_npchitsrc = n; logf_("npchitsrc %d", n);
    } else if (sscanf(ln, "npcdiff %d", &n) == 1) {
        g_npcdiff = n; logf_("npcdiff %d", n);
    } else if (sscanf(ln, "npcz %d", &n) == 1) {
        g_npcz = n; logf_("npcz %d", n);
    } else if (sscanf(ln, "npcface %d", &n) == 1) {
        g_npcface = n; logf_("npcface %d", n);
    } else if (sscanf(ln, "nmslayers %d", &n) == 1) {
        g_nmslayers = n < 0 ? 0 : n > 3 ? 3 : n; logf_("nmslayers %d", g_nmslayers);
    } else if (sscanf(ln, "mslog %d", &n) == 1) {
        g_mslog = n; logf_("mslog %d", n);
    } else if (sscanf(ln, "nresync %d", &n) == 1) {
        g_nresync = n; logf_("nresync %d", n);
    } else if (sscanf(ln, "doorsync %d", &n) == 1) {
        g_doorsync = n; logf_("doorsync %d", n);
    } else if (sscanf(ln, "sigsync %d", &n) == 1) {
        g_sigsync = n; logf_("sigsync %d (%d allowed, %d denied)", n, g_sig_nallow, g_sig_ndeny);
    } else if (sscanf(ln, "sigallow %lx", &a) == 1 || sscanf(ln, "sigdeny %lx", &a) == 1) {
        /* sigallow <crc32>: send this signal too (sigsync 1); sigdeny <crc32>: never send it (sigsync 2) */
        int al = ln[3] == 'a';
        unsigned *l = al ? g_sig_allow : g_sig_deny;
        int *nl = al ? &g_sig_nallow : &g_sig_ndeny;
        if (!sig_listed(l, *nl, (unsigned)a) && *nl < 32) l[(*nl)++] = (unsigned)a;
        logf_("%s %08lx (%d listed)", al ? "sigallow" : "sigdeny", a, *nl);
    } else if (sscanf(ln, "keeppkg %d", &g_keeppkg) == 1) {
        logf_("keeppkg: %d", g_keeppkg);
    } else if (sscanf(ln, "avdock %d %f %f %f %f", &g_av_dock, &g_av_dockp[0], &g_av_dockp[1], &g_av_dockp[2], &g_av_dockp[3]) >= 1) {
        logf_("avdock %d: forward %.2f left %.2f up %.2f turn %.0f", g_av_dock, g_av_dockp[0], g_av_dockp[1], g_av_dockp[2], g_av_dockp[3]);
    } else if (sscanf(ln, "dncarry %f %f %f %f", &fx, &g_dn_cpos[0], &g_dn_cpos[1], &g_dn_cpos[2]) >= 1) {
        /* dncarry <m/s> [right ahead up]: walking speed with a man on the shoulder; where the carried one sees it from */
        g_dn_cspeed = fx; logf_("dncarry %.2f m/s, view %.2f %.2f %.2f", g_dn_cspeed, g_dn_cpos[0], g_dn_cpos[1], g_dn_cpos[2]);
    } else if (!strncmp(ln, "dnties ", 7)) {
        /* dnties <0|1|2>: tie the avatar to our player like a carried man / the healer, 0 frees it (test) */
        dn_tie(atoi(ln + 7)); if (!atoi(ln + 7)) g_av_dock = 0;
        logf_("dnties %d", atoi(ln + 7));
    } else if (!strncmp(ln, "entms ", 6)) {
        /* entms <avatar|me> <movement name> <layer> <force> <from s>: load a movement on a pawn and play it (research) */
        char who[8], nm[96]; int ly = 0, fo = 1; float fr = 0.0f;
        if (sscanf(ln + 6, "%7s %95s %d %d %f", who, nm, &ly, &fo, &fr) >= 2) ent_ms(who[0] == 'a' ? g_av_id : g_net_id, nm, ly, fo, fr);
    } else if (!strncmp(ln, "avms ", 5)) {
        /* avms <clip name> <layer> <force> <from s>: play a move state on the avatar (research) */
        char nm[96]; int ly = 0, fo = 1; float fr = 0.0f;
        if (sscanf(ln + 5, "%95s %d %d %f", nm, &ly, &fo, &fr) >= 1) avatar_ms(nm, ly, fo, fr);
    } else if (sscanf(ln, "malcut %u %d %f %d", &g_mal_cut, &g_mal_force, &g_mal_seek, &g_mal_pills) >= 1) {
        logf_("malcut: end %u ms, force %d, from %.2f s, pills %d", g_mal_cut, g_mal_force, g_mal_seek, g_mal_pills);
    } else if (sscanf(ln, "drvdump %llu", &id) == 1) {
        /* drvdump <id>: the signals the current state (+0x18) of each of the pawn's state machines takes (FUN_102ce5c0: state +0xC/+0x10,
         * 0x24 bytes each, signal at +0x10, state time +0x2C), the queue (+0x1C/+0x20) and the pawn's flags */
        BYTE *pw = pawn_comp_of(id), *pd = pw ? *(BYTE **)(pw + 0x10) : NULL, *drv = pw ? (BYTE *)((void *(__attribute__((thiscall)) *)(void *))(*(void ***)pw)[0x78 / 4])(pw) : NULL;
        if (!drv || IsBadReadPtr(drv, 0x14) || !pd) logf_("drvdump %llu: no driver", id);
        else {
            int c = *(int *)(drv + 0x10), mi, l, q;
            logf_("drvdump %llu: %d machines, flags want %08x %08x has %08x %08x", id, c, *(unsigned *)(pd + 0x144), *(unsigned *)(pd + 0x148), *(unsigned *)(pd + 0x2D4), *(unsigned *)(pd + 0x2D8));
            hexdump_(drv, 0x20);
            for (mi = 0; mi < c && mi < 8; mi++) {
                BYTE *arr = *(BYTE **)(drv + 0xC), *ma, *st;
                char b[900]; int o = 0;
                if (IsBadReadPtr(arr + 4 * mi, 4) || IsBadReadPtr(ma = *(BYTE **)(arr + 4 * mi), 0x40)) { logf_("  machine %d unreadable", mi); continue; }
                for (l = 0; l < 2; l++) {
                    BYTE *e; int n2;
                    st = *(BYTE **)(ma + 0x18);
                    if (!l && (!st || IsBadReadPtr(st, 0x40))) continue;
                    e = l ? *(BYTE **)(ma + 0x1C) : *(BYTE **)(st + 0xC); n2 = l ? *(int *)(ma + 0x20) : *(int *)(st + 0x10);
                    o += snprintf(b + o, sizeof b - o, l ? " | queue" : "sinks");
                    for (q = 0; q < n2 && q < 80 && !IsBadReadPtr(e + q * (l ? 4 : 0x24), l ? 4 : 0x24) && o < 860; q++) o += snprintf(b + o, sizeof b - o, " %08x", *(unsigned *)(e + (l ? q * 4 : q * 0x24 + 0x10)));
                }
                { BYTE *s2 = *(BYTE **)(ma + 0x18); int ok = s2 && !IsBadReadPtr(s2, 0x40);
                  logf_("  drvm %llu %d %p state %p vt %x [%08x %08x %08x] time %.2f byte34 %u: %s", id, mi, ma, s2, ok ? *(unsigned *)s2 - (unsigned)g_base : 0, ok ? *(unsigned *)(s2 + 4) : 0, ok ? *(unsigned *)(s2 + 8) : 0, ok && !IsBadReadPtr(*(void **)(s2 + 8), 0x10) ? (*(unsigned **)(s2 + 8))[2] : 0, ok ? *(float *)(s2 + 0x2C) : 0, ma[0x34], b); }
            }
        }
    } else if (sscanf(ln, "pawnsig %llu %lx", &id, &a) == 2) {
        /* pawnsig <id> <signal crc32>: a signal for the pawn's GO state machine (e.g. b2b02045 entervehicle_new) */
        BYTE *pw = pawn_comp_of(id == 1 ? g_net_id : id == 2 ? g_av_id : id);
        if (pw) pawn_state_event(pw, (unsigned)a);
        logf_("pawnsig %llu %08lx: %s", id, a, pw ? "sent" : "no pawn");
    } else if (!strncmp(ln, "vmouse ", 7)) {
        int mx = 0, my = 0;
        if (sscanf(ln + 7, "%d %d", &mx, &my) == 2) vmouse_cmd(mx, my);
    } else if (sscanf(ln, "dntie %f %f %f", &g_dn_tiep[0], &g_dn_tiep[1], &g_dn_tiep[2]) == 3) {
        /* dntie <right> <ahead> <up>: where the carried man hangs; dnvdock <right ahead up turn>: the healer seen by the wounded */
        if (g_dn_carry) dn_tie(1);
        logf_("dntie %.2f %.2f %.2f", g_dn_tiep[0], g_dn_tiep[1], g_dn_tiep[2]);
    } else if (sscanf(ln, "dnvdock %f %f %f %f", &g_dn_vdock[0], &g_dn_vdock[1], &g_dn_vdock[2], &g_dn_vdock[3]) == 4) {
        if (g_av_dock) dn_tie(2);
        logf_("dnvdock %.2f %.2f %.2f %.0f", g_dn_vdock[0], g_dn_vdock[1], g_dn_vdock[2], g_dn_vdock[3]);
    } else if (!strncmp(ln, "dnleft ", 7)) {
        /* dnleft <ms>: so much is left until we die (test) */
        g_dn_at = GetTickCount() - g_dn_total + (DWORD)atoi(ln + 7); logf_("dnleft: %s ms", ln + 7);
    } else if (sscanf(ln, "dneye %f %f %f", &g_dn_eye[0], &g_dn_eye[1], &g_dn_eye[2]) == 3) {
        logf_("dneye: standing %.2f crouched %.2f ahead %.2f", g_dn_eye[0], g_dn_eye[1], g_dn_eye[2]);
    } else if (!strcmp(ln, "pairst")) {
        int w;
        for (w = 0; w < 2; w++) {
            void *h = NULL;
            BYTE *o = entity_obj(w ? g_av_id : g_net_id, &h);
            if (h) (*(int *)((BYTE *)h + 8))--;
            if (o) logf_("pairst %s: clip %x, at %.2f %.2f %.2f, x axis %.2f %.2f, y axis %.2f %.2f", w ? "avatar" : "me", ent_ms_now(o), *(float *)(o + 0x60), *(float *)(o + 0x64), *(float *)(o + 0x68),
                         *(float *)(o + 0x30), *(float *)(o + 0x34), *(float *)(o + 0x40), *(float *)(o + 0x44));
            if (o && !w) {                     /* our camera in our own axes: right, ahead, up */
                BYTE *mgr = *(BYTE **)(g_base + 0x1645578), **arr = mgr && *(unsigned *)(mgr + 8) ? *(BYTE ***)(mgr + 4) : NULL, *v = arr ? *(BYTE **)(arr[0] + 4) : NULL;
                float *x = (float *)(o + 0x30), *y = (float *)(o + 0x40), *c = (float *)(v + 0x18), d0, d1;
                if (!v) continue;
                d0 = c[0] - *(float *)(o + 0x60); d1 = c[1] - *(float *)(o + 0x64);
                logf_("pairst cam: at %.2f %.2f %.2f, looks %.2f %.2f %.2f, up %.2f %.2f", d0 * x[0] + d1 * x[1], d0 * y[0] + d1 * y[1], c[2] - *(float *)(o + 0x68),
                      *(float *)(v + 0x58) * x[0] + *(float *)(v + 0x5C) * x[1], *(float *)(v + 0x58) * y[0] + *(float *)(v + 0x5C) * y[1], *(float *)(v + 0x60),
                      *(float *)(v + 0x64) * x[0] + *(float *)(v + 0x68) * x[1], *(float *)(v + 0x64) * y[0] + *(float *)(v + 0x68) * y[1]);
            }
        }
    } else if (!strncmp(ln, "mspair ", 7)) {
        /* mspair <me|avatar> <movement> [0|1]: a two-person clip on both bodies, the named one leads */
        char w[16] = "", m[80] = "";
        int dp = 1;
        sscanf(ln + 7, "%15s %79s %d", w, m, &dp);
        ms_pair(!strcmp(w, "avatar"), m, dp);
    } else if (!strncmp(ln, "mshold ", 7)) {
        /* mshold <me|avatar> <movement|0>: keep a body clip, asked for again whenever the state machine changes it */
        int w = !strncmp(ln + 7, "avatar", 6);
        const char *m = strchr(ln + 7, ' ');
        ms_hold(w, m && m[1] != '0' ? m + 1 : NULL);
    } else if (sscanf(ln, "avpair %d", &n) == 1) {
        pair_link(n);
    } else if (sscanf(ln, "bbset %llu %lx %llx", &id, &a, &k0x) == 3) {
        logf_("bbset %llu %08lx = %llx: %d, reads %llx", id, a, k0x, pawn_bb_set_u64(id, (unsigned)a, k0x), pawn_bb_u64(id, (unsigned)a));
    } else if (sscanf(ln, "vehgetin %llu %llu", &id, &k0x) == 2 || sscanf(ln, "vehgetout %llu %llu", &id, &k0x) == 2) {
        /* vehgetin / vehgetout <pawn> <vehicle>: the vehicle's own get-in E5740 (seat, CurrentVehicleID, "get in
         * vehicle" event, anim var v13 = vehicle anim type impl+4) / get-out E5B40 */
        BYTE *im = veh_impl(k0x), *pw = pawn_comp_of(id);
        int in = ln[6] == 'i';
        if (!im || !pw) { logf_("vehget: vehicle impl %p pawn %p", im, pw); return; }
        logf_("vehget%s %llu %llu: call ok %d, seat now %d, pawn current vehicle %llx", in ? "in" : "out", id, k0x,
              veh_seat_call(in ? 4 : 5, im, 0, pw), veh_seat_of(im, id), pawn_bb_u64(id, 0xFD1BA782u));
    } else if (sscanf(ln, "vehenter %llu %llu", &id, &k0x) == 2) {
        /* vehenter <pawn> <vehicle>: target vehicle into the pawn's blackboard, then its own enter-vehicle request */
        BYTE *pw = pawn_comp_of(id);
        int ok = pw && pawn_bb_set_u64(id, 0x1BAA9B71u, k0x);
        logf_("vehenter %llu %llu: target set %d (reads %llx), call ok %d", id, k0x, ok, pawn_bb_u64(id, 0x1BAA9B71u),
              ok ? veh_seat_call(3, NULL, 0, pw) : 0);
    } else if (sscanf(ln, "animvars %llu", &id) == 1) {
        /* animvars <id>: the anim graph variables v00-v6F (anim comp FDF190 +0x1C -> +0x10), 16 per line */
        void *hd = NULL;
        BYTE *obj = entity_obj(id, &hd);
        unsigned *v;
        int i;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (!(v = npc_animvars(obj))) { logf_("animvars %llu: none", id); return; }
        for (i = 0; i < NANM_VARS; i += 16)
            logf_("animvars %llu v%02X: %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x %08x", id, i, v[i], v[i + 1], v[i + 2],
                  v[i + 3], v[i + 4], v[i + 5], v[i + 6], v[i + 7], v[i + 8], v[i + 9], v[i + 10], v[i + 11], v[i + 12], v[i + 13], v[i + 14], v[i + 15]);
    } else if (sscanf(ln, "vehsync %d", &n) == 1) {
        g_vehsync = n;
        logf_("vehsync %s", n ? "on" : "off");
    } else if (sscanf(ln, "vehseats %llu", &id) == 1) {
        /* vehseats <vehicle id>: CVehicle component, its impl (+0x10) and the seats (impl +0xC, stride 0x50, count +0x10) */
        typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
        void *hd = NULL;
        BYTE *obj = entity_obj(id, &hd), *vc, *im;
        unsigned i, n;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (!obj) { logf_("vehseats %llu: no entity", id); return; }
        vc = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDF990));
        if (!vc || IsBadReadPtr(vc, 0x20) || IsBadReadPtr(im = *(BYTE **)(vc + 0x10), 0x20)) { logf_("vehseats %llu: no CVehicle", id); return; }
        n = *(unsigned *)(im + 0x10);
        logf_("vehseats %llu: comp %p impl %p seats %u at %p", id, vc, im, n, *(void **)(im + 0xC));
        hexdump_(im, 0x40);
        for (i = 0; i < n && i < 8; i++) if (!IsBadReadPtr(*(BYTE **)(im + 0xC) + i * 0x50, 0x50)) hexdump_(*(BYTE **)(im + 0xC) + i * 0x50, 0x50);
    } else if (sscanf(ln, "avtake %llu", &id) == 1) {
        /* avtake <gadget entity>: bind it to the avatar's hand animation with its gadget comp FUN_10156b40(pawn comp)
         * and show it (Lua SetVisibility), as av_compass does for the GPS. RE only. */
        typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
        typedef void (__attribute__((thiscall)) *take_t)(void *gadget, void *pawn);
        void *h1 = NULL, *h2 = NULL, *pawn = NULL, *gc = NULL;
        BYTE *ao = g_av_id ? entity_obj(g_av_id, &h1) : NULL, *go = entity_obj(id, &h2);
        char code[96], out[32];
        if (h1) (*(int *)((BYTE *)h1 + 8))--;
        if (h2) (*(int *)((BYTE *)h2 + 8))--;
        if (ao) pawn = ((gcomp_t)(g_base + 0x4E2CC0))(ao, (void *)(g_base + 0xFDE39C));
        if (go) gc = ((gcomp_t)(g_base + 0x4E2CC0))(go, (void *)(g_base + 0xFDFFB4));
        if (!pawn || !gc) { logf_("avtake %llu: pawn %p gadget %p", id, pawn, gc); return; }
        ((take_t)(g_base + 0x156B40))(gc, pawn);
        snprintf(code, sizeof code, "SetVisibility('%llu', true) __out = 'ok'", id);
        lua_eval(code, out, sizeof out);
        logf_("avtake %llu: bound to the avatar's hands", id);
    } else if (strncmp(ln, "attach ", 7) == 0) {
        /* attach <child id> <parent id> <bone hash hex> qx qy qz qw x y z: FUN_104e11b0(parent, child handle, &bone, 0, 0),
         * then local rotation FUN_104df660 and position FUN_104e01b0 (see av_compass). RE only. */
        typedef void (__attribute__((thiscall)) *attach_t)(void *parent, void *child, const unsigned *bone, int a, int b);
        typedef void (__attribute__((thiscall)) *lrot_t)(void *ent, const float *q, int f);
        typedef void (__attribute__((thiscall)) *lpos_t)(void *ent, float x, float y, float z);
        static float q[4] __attribute__((aligned(16)));
        unsigned long long cid, pid;
        unsigned bone;
        float x, y, z;
        void *ch = NULL, *ph = NULL;
        BYTE *co, *po;
        if (sscanf(ln + 7, "%llu %llu %x %f %f %f %f %f %f %f", &cid, &pid, &bone, &q[0], &q[1], &q[2], &q[3], &x, &y, &z) != 10) { logf_("attach: bad arguments"); return; }
        co = entity_obj(cid, &ch); po = entity_obj(pid, &ph);
        if (ph) (*(int *)((BYTE *)ph + 8))--;
        if (!co || !po || !ch) { if (ch) (*(int *)((BYTE *)ch + 8))--; logf_("attach: no entity (%p %p)", co, po); return; }
        ((attach_t)(g_base + 0x4E11B0))(po, ch, &bone, 0, 0);   /* releases the reference entity_obj took on ch */
        ((lrot_t)(g_base + 0x4DF660))(co, q, 0);
        ((lpos_t)(g_base + 0x4E01B0))(co, x, y, z);
        logf_("attach: %llu to %llu bone %08x rot %.3f %.3f %.3f %.3f pos %.3f %.3f %.3f", cid, pid, bone, q[0], q[1], q[2], q[3], x, y, z);
    } else if (sscanf(ln, "vcall1 %lx %lx %d", &a, &pv, &n) == 3) {
        /* vcall1 <obj> <vtable byte offset> <int>: thiscall obj->vf(int) for one-argument methods (RET 4). RE only. */
        if (IsBadReadPtr((void *)a, 4) || IsBadReadPtr(*(void **)a, pv + 4)) { logf_("vcall1 %lx: bad object", a); return; }
        logf_("vcall1 %lx +%lx (%p) -> %08x", a, pv, (*(void ***)a)[pv / 4],
              ((unsigned (__attribute__((thiscall)) *)(void *, int))(*(void ***)a)[pv / 4])((void *)a, n));
    } else if (sscanf(ln, "vcall %lx %lx", &a, &pv) == 2 || sscanf(ln, "vcallp %lx %lx", &a, &pv) == 2) {
        /* vcall <obj> <vtable byte offset> [f1 f2 f3 f4]: thiscall obj->vf(f1..f4 by value); vcallp passes a pointer
         * to f1..f4 instead (vector setters) and logs what the callee left there. Logs eax. RE only. */
        typedef unsigned (__attribute__((thiscall)) *vc_t)(void *, float, float, float, float);
        typedef unsigned (__attribute__((thiscall)) *vcp_t)(void *, float *);
        static float f[4];
        int byptr = ln[5] == 'p';
        unsigned r;
        f[0] = f[1] = f[2] = f[3] = 0;
        sscanf(ln + 5 + byptr, " %*x %*x %f %f %f %f", &f[0], &f[1], &f[2], &f[3]);
        if (IsBadReadPtr((void *)a, 4) || IsBadReadPtr(*(void **)a, pv + 4)) { logf_("vcall %lx: bad object", a); return; }
        r = byptr ? ((vcp_t)(*(void ***)a)[pv / 4])((void *)a, f)
                  : ((vc_t)(*(void ***)a)[pv / 4])((void *)a, f[0], f[1], f[2], f[3]);
        logf_("vcall %lx +%lx (%p) -> %08x, vec %.3f %.3f %.3f %.3f", a, pv, (*(void ***)a)[pv / 4], r, f[0], f[1], f[2], f[3]);
    } else logf_("native: unknown command: %s", ln);
}

static void run_native(void)
{
    FILE *f = fopen(g_natpath, "rb");
    char ln[256];
    if (!f) return;
    while (fgets(ln, sizeof ln, f)) {
        ln[strcspn(ln, "\r\n")] = 0;
        if (ln[0]) native_cmd(ln);
    }
    fclose(f);
    remove(g_natpath);
    logf_("native commands done");
}


/* ---- per-frame position hold (test) ---- */
static BYTE *entity_obj(unsigned long long id, void **holder_out)
{
    void **pm = (void **)(g_base + RVA_ENTMGR_PTR);
    void *holder = NULL;
    if (IsBadReadPtr(pm, 4) || !*pm) return NULL;
    ((getent_t)(g_base + RVA_GETENTITY))(*pm, &holder, (unsigned)id, (unsigned)(id >> 32));
    if (!holder || IsBadReadPtr(holder, 16)) return NULL;
    *holder_out = holder;
    return *(BYTE **)((BYTE *)holder + 0xC);
}

static void hold_tick(void)
{
    void *holder = NULL;
    BYTE *obj;
    if (!g_hold || g_nstates == 0 || GetCurrentThreadId() != g_states[0].thread) return;
    obj = entity_obj(g_hold_id, &holder);
    if (obj) {
        float *p = (float *)(obj + 0x60);
        g_hold_ticks++;
        if (g_hold_ticks <= 10 || g_hold_ticks % 120 == 0)
            logf_("hold tick %lu: engine left %.3f %.3f %.3f", g_hold_ticks, p[0], p[1], p[2]);
        p[0] = g_hold_pos[0]; p[1] = g_hold_pos[1]; p[2] = g_hold_pos[2];
    }
    if (holder) (*(int *)((BYTE *)holder + 8))--;
}

/* ---- own UDP transport: position exchange between two copies ---- */
#pragma pack(push, 1)
typedef struct { unsigned magic, seq; float pos[3]; float dir[2]; } NetPkt;
/* extended packet: NetPkt plus raw fields of the game's own ThirdParty memento for the sender's player, filled by the
 * game's encoder FUN_100a6ec0 (velocity and aim angles as quantized ints, both sides use the same bit counts), and
 * the stance bit (+0x104), move mode (+0x11C) and flag (+0x110). Old 28-byte packets are still accepted. */
typedef struct { NetPkt b; int vel[3]; int aim[4]; unsigned char s104, s11c, s110, valid; } NetPktX;
/* v2: plus the archetype name of the weapon in the sender's hands ("" = none / holstered); v3: plus the last bullet
 * the sender fired (CWeaponEventFireBullet: sequence, point +0x40, target point +0x4C, mode +0x64) */
typedef struct { NetPktX x; char weap[48]; } NetPktX2;
typedef struct { NetPktX2 w; unsigned shot_seq; float shot_p[3], shot_t[3]; int shot_mode; } NetPktX3;
/* v4: plus world state from the host (worldsync host): time of day (environment object +0x260, fraction of a day)
 * and day counter (+0x4EC); world_valid = 1 when sent by a host */
typedef struct { NetPktX3 s; float tod; int day; int world_valid; } NetPktX4;
#pragma pack(pop)
#define NET_MAGIC 0x43324346u
static SOCKET g_ns = INVALID_SOCKET;
static struct sockaddr_in g_peer;
static DWORD g_net_lastsend, g_net_lastlog, g_net_lastfind, g_net_lastrx;
static unsigned g_net_seq, g_net_tx, g_net_rx, g_net_drop;
static NetPkt g_remote;
static NetPktX g_rx_ext;          /* last extended fields from the peer (valid = 0 when the peer sends old packets) */
static BYTE *g_tx_mem, g_tx_this[0x40], *g_av_comp;
static void *g_tx_wcur;                     /* sender: weapon component last seen in our hands */
static char g_tx_weap[48], g_rx_weap[48], g_av_weap[48];
/* shots: our player's bullets seen by the hooked beautifier event slot, and the peer's last bullet */
static unsigned g_shot_seq, g_rx_shot_seq, g_av_shot_seq;
static float g_shot_p[3], g_shot_t[3], g_rx_shot_p[3], g_rx_shot_t[3];
static int g_shot_mode, g_rx_shot_mode;
static void *g_shot_bt, *g_shot_vt[64], *g_shot_orig;
static DWORD g_av_weap_try;
static void np_watch(void);
static unsigned g_tx_ok, g_tx_lastlog;
/* world sync: the host sends its time of day and day counter, the joiner follows (worldsync host | join | off) */
static int g_ws_role, g_rx_world, g_rx_day;
static float g_rx_tod;
static BYTE *g_env;
static BYTE *env_obj(void)
{
    /* the environment / time-of-day object (ctor FUN_10123d00, vtable RVA E1F190, second vtable E1F168) */
    MEMORY_BASIC_INFORMATION mbi;
    BYTE *p = NULL;
    static BYTE chunk[0x10000];
    unsigned v1 = (unsigned)(g_base + 0xE1F190), v2 = (unsigned)(g_base + 0xE1F168);
    if (g_env && !IsBadReadPtr(g_env, 0x500) && *(unsigned *)g_env == v1) return g_env;
    g_env = NULL;
    while (!g_env && VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi) {
        if (mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) && (mbi.Protect & PAGE_READWRITE) && mbi.RegionSize < 0x20000000) {
            BYTE *rb = (BYTE *)mbi.BaseAddress, *rend = rb + mbi.RegionSize, *c;
            for (c = rb; c < rend && !g_env; c += sizeof chunk) {
                size_t n = (size_t)(rend - c), k;
                if (n > sizeof chunk) n = sizeof chunk;
                if (!safe_read(c, chunk, n)) continue;
                for (k = 0; k + 8 <= n; k += 4)
                    if (*(unsigned *)(chunk + k) == v1 && *(unsigned *)(chunk + k + 4) == v2) { g_env = c + k; break; }
            }
        }
        p = (BYTE *)mbi.BaseAddress + mbi.RegionSize;
    }
    if (g_env) logf_("worldsync: environment object %p (time %.4f, day %d)", g_env, *(float *)(g_env + 0x260), *(int *)(g_env + 0x4EC));
    return g_env;
}
static void world_tick(DWORD now)
{
    /* joiner: follow the host's time when it differs by more than ~2 game minutes; FUN_1011ac10 / FUN_1011d450 are
     * what the time setter FUN_1011da90 calls after writing +0x260 (sky / lighting refresh) */
    static DWORD last;
    BYTE *env;
    float d;
    if (g_ws_role != 2 || !g_rx_world || now - last < 1000) return;
    last = now;
    if (!(env = env_obj())) return;
    d = *(float *)(env + 0x260) - g_rx_tod;
    if (d < 0) d = -d;
    if (d > 43200.0f) d = 86400.0f - d;  /* +0x260 is game seconds since midnight */
    if (d > 60.0f || *(int *)(env + 0x4EC) != g_rx_day) {
        logf_("worldsync: time %.4f day %d -> host %.4f day %d", *(float *)(env + 0x260), *(int *)(env + 0x4EC), g_rx_tod, g_rx_day);
        *(float *)(env + 0x260) = g_rx_tod; *(int *)(env + 0x4EC) = g_rx_day;
        ((void (__attribute__((thiscall)) *)(void *))(g_base + 0x11AC10))(env);
        ((void (__attribute__((thiscall)) *)(void *))(g_base + 0x11D450))(env);
    }
}
/* fire state: the encoder copies "state +4 bit 3" (on while the trigger fires) into ThirdParty +0x104, but it is sampled
 * only at send time (20 Hz) and a shot sets it for a frame or two, so the sender latches it every frame; the receiver
 * either lets the weapon graph fire from that state (default) or fires directly (`avfiremode direct`) */
static BYTE *g_tx_pawn;
static unsigned g_tx_latch, g_tx_latched, g_av_directfire;
static void fire_latch_tick(void)
{
    if (g_tx_pawn && !IsBadReadPtr(g_tx_pawn + 0x2D0, 8) && (g_tx_pawn[0x2D0 + 4] & 8)) g_tx_latch = 1;
}
static unsigned long long g_av_id;
static BYTE *g_av_body, *g_av_mat;
static void av_init_ptr(void) { g_av_body_p = &g_av_body; }
static float g_av_cur[3], g_av_dir[2];
static int g_av_have;
static DWORD g_av_lastspawn, g_av_lastfind;

/* NetPlayer avatar mode (`avmode np [archetype] [yaw offset deg] [offset x] [offset y]`): the avatar is a buddy-archetype
 * pawn with an added pawn net component in the ThirdParty role and the CPawnBeautifierNetPlayer base beautifier, and
 * the probe writes the ThirdParty memento every tick the way the net layer would (see local notes for the layout) */
static int g_av_np;
static char g_av_arch[96] = "buddies.UFLL.UFLL_HQDoorman";
static float g_av_yawoff, g_av_off[2];
static BYTE *g_av_mem;
static int g_av_npstate;
static float g_av_lastpos[3], g_av_vel[3], g_av_logpos[3];
static DWORD g_av_lastlog;
static float g_av_hp;
static unsigned g_av_hpmax;
static int g_av_smhave;
static unsigned g_av_lastseq;
static DWORD g_av_lastt;

typedef void *(*np_factory_t)(void);
typedef void (__attribute__((thiscall)) *np_addcomp_t)(void *ent, void *comp);
typedef void *(__attribute__((thiscall)) *np_getcomp_t)(void *ent, void *key);
typedef void *(__attribute__((thiscall)) *np_find_t)(void *repo, unsigned *key);
typedef void (__attribute__((thiscall)) *np_vf0_t)(void *self);
typedef void (__attribute__((thiscall)) *np_vfdel_t)(void *self, int flags);
typedef void *(__attribute__((thiscall)) *np_vfclone_t)(void *self);
typedef void (__attribute__((thiscall)) *np_vfbind_t)(void *self, void *pawn, void *bcomp);

/* quantized memento field {vtable, dirty byte +4, frac +8, ?, bits +0x10}: value = frac * scale / (2^bits - 1) */
static void np_q(BYTE *f, float v, float scale)
{
    unsigned bits = *(unsigned *)(f + 0x10);
    if (bits == 0 || bits > 31) return;
    *(int *)(f + 8) = (int)lrintf(v / scale * (float)((1u << bits) - 1));
    f[4] = 1;
}

/* position block (memento+4 or +0x1A4): per axis cell*4 + frac*4/(2^bits-1); frac fields at +0xC/+0x20/+0x34, cells
 * {vtable, dirty +4, int +8} at +0x48/+0x54/+0x60 */
static float np_dq(const BYTE *f, float scale);
/* read back a position written like np_pos (cell of 4 m + quantized offset) */
static void np_rpos(const BYTE *b, float *p)
{
    int k;
    for (k = 0; k < 3; k++) p[k] = *(const int *)(b + 0x48 + 0xC * k + 8) * 4.0f + np_dq(b + 0xC + 0x14 * k, 4.0f);
}
static void np_pos(BYTE *b, const float *p)
{
    int k;
    for (k = 0; k < 3; k++) {
        int cell = (int)floorf(p[k] / 4.0f);
        BYTE *c = b + 0x48 + 0xC * k;
        *(int *)(c + 8) = cell; c[4] = 1;
        np_q(b + 0xC + 0x14 * k, p[k] - cell * 4.0f, 4.0f);
    }
}

static float np_dq(const BYTE *f, float scale)
{
    unsigned bits = *(const unsigned *)(f + 0x10);
    if (bits == 0 || bits > 31) return 0;
    return *(const int *)(f + 8) * scale / (float)((1u << bits) - 1);
}

/* sender: let the game's own ThirdParty encoder (FUN_100a6ec0, the NetPlayer writer) fill a private memento from our
 * player and copy its velocity, aim angles, stance bit, move mode and flag into the packet. The encoder only reads
 * this+0x10 (the pawn component, as the beautifier bind FUN_105545b0 stores it), so a small fake object will do. */
/* our player's bullets: in MP the pawn's NetPlayer gets every CWeaponEventFireBullet in its event slot (vf+0x54,
 * FUN_100a5830) and keeps point / target / mode for the ThirdParty fire block. Our player has the Player beautifier
 * instead, so its base beautifier gets a private copy of its vtable with slot 0x54 pointing here: record the bullet,
 * then call the original slot. */
typedef unsigned (__attribute__((thiscall)) *bt_event_t)(void *self, int *ev);
static int g_lx_inshot, g_lx_ntypes;
static unsigned g_lx_types[8];
static unsigned __attribute__((thiscall)) shot_hook(void *self, int *ev)
{
    if (g_lx_inshot && ev && !IsBadReadPtr(ev, 8) && g_lx_ntypes < 8) {
        /* research: every event type the player's beautifier gets while our weapon is shooting */
        typedef BYTE *(__attribute__((thiscall)) *type1_t)(void *o);
        BYTE *ty = ((type1_t)(*(void ***)ev)[1])(ev);
        if (ty && !IsBadReadPtr(ty, 0x20)) { unsigned d = *(unsigned *)(ty + 4); g_lx_types[g_lx_ntypes++] = d >= 1 && d < 6 ? *(unsigned *)(ty + 4 + 4 * d) : 0; }
    }
    if (ev && !IsBadReadPtr(ev, 0x68)) {
        typedef void *(__attribute__((thiscall)) *type_t)(void *o);
        BYTE *ty;
        if (*(int *)(g_base + 0xFE15E4) == 0) ((void (*)(void))(g_base + 0xA4E80))();
        ty = ((type_t)(*(void ***)ev)[1])(ev);
        if (ty && *(unsigned *)(ty + 4) > 3 && *(unsigned *)(ty + 0x14) == *(unsigned *)(g_base + 0xFE15F8)) {
            memcpy(g_shot_p, ev + 0x10, sizeof g_shot_p);
            /* ev +0x4C is the muzzle (shooter side) point; FUN_100a5830 stores it relative to the pawn (scale 3) */
            memcpy(g_shot_t, ev + 0x13, sizeof g_shot_t);
            {
                int i;
                void *hd = NULL;
                BYTE *me = g_bodymat ? NULL : entity_obj(g_net_id, &hd);
                if (hd) (*(int *)((BYTE *)hd + 8))--;
                for (i = 0; i < 3; i++) g_shot_t[i] -= g_bodymat ? *(float *)(g_bodymat + 0x30 + 4 * i) : me ? *(float *)(me + 0x60 + 4 * i) : 0;
            }
            g_shot_mode = ev[0x19];
            g_shot_seq++;
            if (g_shot_seq < 200)
                logf_("shot %u: point (%.2f %.2f %.2f) muzzle offset (%.2f %.2f %.2f) mode %d", g_shot_seq, g_shot_p[0], g_shot_p[1], g_shot_p[2],
                      g_shot_t[0], g_shot_t[1], g_shot_t[2], g_shot_mode);
        }
    }
    return ((bt_event_t)g_shot_orig)(self, ev);
}

/* host: the bullets of synced NPCs. Their base beautifier gets CWeaponEventFireBullet in its event slot (vf+0x54) like a
 * player's; a private copy of that class vtable records the impact point per NPC, sent in NpcEnt.shot */
static void *g_nbt_vt[0x80], *g_nbt_orig;
static struct { unsigned long long id; BYTE *bt; float p[3]; DWORD t; unsigned n, sent; } g_nbs[64];   /* n: bullets, points of one frame (pellets, walls shot through) count once */
static unsigned __attribute__((thiscall)) nbt_hook(void *self, int *ev)
{
    if (ev && !IsBadReadPtr(ev, 0x68)) {
        typedef void *(__attribute__((thiscall)) *type_t)(void *o);
        BYTE *ty = ((type_t)(*(void ***)ev)[1])(ev);
        if (ty && *(unsigned *)(ty + 4) > 3 && *(unsigned *)(ty + 0x14) == *(unsigned *)(g_base + 0xFE15F8)) {
            int i;
            static unsigned nlog; for (i = 0; i < 64; i++) if (g_nbs[i].bt == self) { DWORD tn = GetTickCount(); memcpy(g_nbs[i].p, (BYTE *)ev + 0x40, 12); if (tn - g_nbs[i].t > 40) { g_nbs[i].t = tn; g_nbs[i].n++; } break; } if (nlog++ < 20) logf_("npc bullets: bullet event, slot %d, point (%.1f %.1f %.1f)", i, *(float *)((BYTE *)ev + 0x40), *(float *)((BYTE *)ev + 0x44), *(float *)((BYTE *)ev + 0x48));
        }
    }
    return ((bt_event_t)g_nbt_orig)(self, ev);
}
/* put NPC <id> on the copy; returns its last impact point slot or NULL */
static float *nbt_point(unsigned long long id, BYTE *obj)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    BYTE *bc = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4)), *bt = bc ? *(BYTE **)(bc + 0x2C) : NULL;
    void **vt;
    int i, fr = -1;
    if (*(int *)(g_base + 0xFE15E4) == 0) return NULL;
    if (!bt || IsBadReadPtr(bt, 4)) return NULL;
    vt = *(void ***)bt;
    if (vt != g_nbt_vt) {
        if (!g_nbt_orig) {
            if (IsBadReadPtr(vt, sizeof g_nbt_vt)) return NULL;
            memcpy(g_nbt_vt, vt, sizeof g_nbt_vt); g_nbt_orig = vt[0x54 / 4]; g_nbt_vt[0x54 / 4] = (void *)nbt_hook;
            logf_("npc bullets: NPC base beautifier class %x hooked", (unsigned)vt - (unsigned)g_base);
        } else if (vt[0x54 / 4] != g_nbt_orig || memcmp(vt, g_nbt_vt, 0x54)) return NULL;
        *(void ***)bt = g_nbt_vt;
    }
    for (i = 0; i < 64; i++) { if (g_nbs[i].id == id) { g_nbs[i].bt = bt; return g_nbs[i].p; } if (fr < 0 && !g_nbs[i].id) fr = i; }
    if (fr < 0) fr = (int)(id % 64);
    memset(&g_nbs[fr], 0, sizeof g_nbs[fr]); g_nbs[fr].id = id; g_nbs[fr].bt = bt;
    return g_nbs[fr].p;
}

static unsigned nbt_count(unsigned long long id)
{
    int i;
    for (i = 0; i < 64; i++) if (g_nbs[i].id == id) return g_nbs[i].n;
    return 0;
}

static void shot_hook_install(BYTE *obj)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    BYTE *bc = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4));
    void *bt = bc ? *(void **)(bc + 0x2C) : NULL;
    if (!bt || (bt == g_shot_bt && *(void ***)bt == g_shot_vt) || IsBadReadPtr(*(void **)bt, sizeof g_shot_vt)) return;
    memcpy(g_shot_vt, *(void **)bt, sizeof g_shot_vt);
    g_shot_orig = g_shot_vt[0x54 / 4];
    g_shot_vt[0x54 / 4] = (void *)shot_hook;
    *(void ***)bt = g_shot_vt;
    g_shot_bt = bt;
    logf_("shot hook: player base beautifier %p (vtable copied, event slot was %p)", bt, g_shot_orig);
}

/* research: who calls the weapon's shot method (X = [[weapon+0x24]+0x54], vf+0x20 = FUN_10114330)? `xhook` gives our
 * player's current weapon object X a private vtable copy whose slot 0x20 logs each distinct caller (RVA) and the
 * call stack's next two return addresses, then runs the original. */
static void *g_xh_vt[64], *g_xh_orig, *g_xh_obj;
static unsigned g_xh_seen[16];
static int g_xh_n;
static void __attribute__((thiscall)) xshot_hook(void *self, void *pawn)
{
    unsigned ra = (unsigned)__builtin_return_address(0) - (unsigned)g_base;
    g_xh_calls++;
    int i;
    for (i = 0; i < g_xh_n && g_xh_seen[i] != ra; i++) ;
    if (i == g_xh_n && g_xh_n < 16) {
        /* the game code has no frame pointers: list code addresses found on the stack instead (likely return addresses) */
        unsigned *sp = (unsigned *)__builtin_frame_address(0), lo = (unsigned)g_base + 0x1000, hi = (unsigned)g_base + 0xE00000, got[8];
        int k, n = 0;
        g_xh_seen[g_xh_n++] = ra;
        for (k = 0; k < 160 && n < 8 && !IsBadReadPtr(sp + k, 4); k++) if (sp[k] > lo && sp[k] < hi) got[n++] = sp[k] - (unsigned)g_base;
        logf_("xhook: shot method called from RVA %X, pawn %p, stack code addresses: %X %X %X %X %X %X %X %X", ra, pawn,
              n > 0 ? got[0] : 0, n > 1 ? got[1] : 0, n > 2 ? got[2] : 0, n > 3 ? got[3] : 0, n > 4 ? got[4] : 0, n > 5 ? got[5] : 0,
              n > 6 ? got[6] : 0, n > 7 ? got[7] : 0);
    }
    ((void (__attribute__((thiscall)) *)(void *, void *))g_xh_orig)(self, pawn);
}

/* sender shot counter: bullet events miss shots (e.g. aimed at the ground close by), so the shot method vf+0x20 of the
 * weapon object classes X (vtable RVA E1EA18 for guns, FUN_10114330; E21DE0 for the machete) is hooked in the class
 * vtables themselves and the shots of our own current weapon object are counted. It was a private vtable copy put on our weapon once it had been in our hands
 * for 2 s (hooking during the draw crashed once): a machete drawn and swung at once was never counted, so the avatar
 * did not swing. */
static const unsigned g_lx_cls[2] = { 0xE1EA18, 0xE21DE0 };
static void *g_lx_origs[2];
static BYTE *g_lx_obj, *g_lx_cur;
static unsigned g_lx_shots, g_lx_noevent, g_lx_aimed;
static void __attribute__((thiscall)) lx_hook(void *self, void *pawn)
{
    unsigned before = g_shot_seq;
    void *g_lx_orig = g_lx_origs[*(unsigned *)self == (unsigned)(g_base + g_lx_cls[1])];
    if (self != g_lx_cur) { ((void (__attribute__((thiscall)) *)(void *, void *))g_lx_orig)(self, pawn); return; }
    g_lx_inshot = 1; g_lx_ntypes = 0;
    ((void (__attribute__((thiscall)) *)(void *, void *))g_lx_orig)(self, pawn);
    g_lx_inshot = 0;
    g_lx_shots++;
    if (g_shot_seq == before) g_lx_noevent++;
    if (g_lx_shots <= 300) {
        /* research: per shot - aim angles (our own ThirdParty memento, decoded), bullet events and other event types */
        BYTE *m = g_tx_mem;
        logf_("shotlog %u: aim (%.3f %.3f) bullets %u%s last point (%.2f %.2f %.2f) | events during shot: %d [%08x %08x %08x %08x]", g_lx_shots,
              m ? np_dq(m + 0xAC, 360) : 0.0f, m ? np_dq(m + 0xC0, 360) : 0.0f, g_shot_seq - before, g_shot_seq == before ? " (NONE)" : "",
              g_shot_p[0], g_shot_p[1], g_shot_p[2], g_lx_ntypes, g_lx_types[0], g_lx_types[1], g_lx_types[2], g_lx_types[3]);
    }
}
static void lx_hook_weapon(void *wc)
{
    BYTE *y = wc ? *(BYTE **)((BYTE *)wc + 0x24) : NULL, *x = y ? *(BYTE **)(y + 0x54) : NULL;
    static unsigned other;
    int c;
    if (!x || IsBadReadPtr(x, 4)) { g_lx_cur = NULL; return; }
    c = *(unsigned *)x == (unsigned)(g_base + g_lx_cls[0]) ? 0 : *(unsigned *)x == (unsigned)(g_base + g_lx_cls[1]) ? 1 : -1;
    if (c < 0) {
        if (other != *(unsigned *)x) { other = *(unsigned *)x; logf_("tx: our weapon object %p has class vtable rva %x, shots not counted", x, other - (unsigned)g_base); }
        g_lx_cur = NULL;
        return;
    }
    if (!g_lx_origs[c]) {
        void **slot = (void **)(g_base + g_lx_cls[c] + 0x20);
        DWORD old;
        if (!VirtualProtect(slot, 4, PAGE_READWRITE, &old)) { logf_("tx: class vtable not writable (%lu)", GetLastError()); return; }
        g_lx_origs[c] = *slot;
        *slot = (void *)lx_hook;
        VirtualProtect(slot, 4, old, &old);
        logf_("tx: shot method of weapon class %X hooked (was %p)", g_lx_cls[c], g_lx_origs[c]);
    }
    if (g_lx_cur != x) logf_("tx: counting shots of our weapon object %p", x);
    g_lx_cur = g_lx_obj = x;
}

typedef void (__attribute__((thiscall)) *np_encode_t)(void *self, void *memento);
static unsigned g_enc_faults;
static int __attribute__((noinline)) enc_safe(void *self, void *mem, unsigned long long who)
{
    DWORD seh;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(seh));
    g_enc_seh = seh; g_enc_tid = GetCurrentThreadId();
    if (__builtin_setjmp(g_enc_jb)) {
        g_enc_guard = 0;
        if (++g_enc_faults <= 20 || g_enc_faults % 500 == 0) logf_("encoder fault on %llu (pawn not ready: dying, rescued or loading), packet skipped (%u so far)", who, g_enc_faults);
        return 0;
    }
    g_enc_guard = 1;
    ((np_encode_t)(g_base + 0xA6EC0))(self, mem);
    g_enc_guard = 0;
    return 1;
}
static void tx_encode(BYTE *obj, NetPktX *p, DWORD now)
{
    BYTE *m;
    void *pawn = ((np_getcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
    int k;
    if (!pawn) return;
    if (!g_tx_mem) {
        g_tx_mem = ((np_factory_t)(g_base + 0x40110))();
        logf_("tx: own ThirdParty memento %p", g_tx_mem);
        if (!g_tx_mem) return;
    }
    m = g_tx_mem;
    shot_hook_install(obj);
    *(void **)(g_tx_this + 0x10) = pawn;
    if (!enc_safe(g_tx_this, m, g_net_id)) return;
    for (k = 0; k < 3; k++) p->vel[k] = *(int *)(m + 0x78 + 0x14 * k);
    p->aim[0] = *(int *)(m + 0xB4); p->aim[1] = *(int *)(m + 0xC8);
    p->aim[2] = *(int *)(m + 0xDC); p->aim[3] = *(int *)(m + 0xF0);
    g_tx_pawn = (BYTE *)pawn;
    p->s104 = m[0x104] | (BYTE)g_tx_latch; p->s11c = m[0x11C]; p->s110 = m[0x110]; p->valid = 1;
    if (g_tx_latch && !m[0x104] && ++g_tx_latched <= 30) logf_("tx: fire bit latched between packets (%u)", g_tx_latched);
    g_tx_latch = 0;
    g_tx_ok++;
    {
        /* the weapon in our hands: inventory FUN_1007e140(pawn), mode FUN_10125f40 (1 = weapons), current FUN_10127da0;
         * its archetype name is looked up (Lua GetEntityName) only when the current weapon changes */
        typedef void *(__fastcall *inv_t)(void *pawn);
        typedef int (__attribute__((thiscall)) *iget_t)(void *inv);
        typedef void *(__attribute__((thiscall)) *cur_t)(void *inv);
        typedef void *(__fastcall *gcur_t)(void *impl);
        void *inv = ((inv_t)(g_base + 0x7E140))(pawn), *cur = NULL;
        BYTE *impl = inv ? *(BYTE **)((BYTE *)inv + 4) : NULL;
        if (inv && ((iget_t)(g_base + 0x125F40))(inv) == 1) cur = ((cur_t)(g_base + 0x127DA0))(inv);
        lx_hook_weapon(cur);
        /* bAutoDraw (inventory impl +0x4E, archetype setting 1 for the player) comes back 0 from the saves: then the
         * weapon graph's "try auto-draw" (inventory request 18) never takes the weapon back after a grenade, a door
         * or a vehicle - the same without the probe. Set it back unless coop_flags.txt says noautodraw. */
        if (impl && !g_noautodraw && !impl[0x4E]) { impl[0x4E] = 1; logf_("tx: our inventory %p had bAutoDraw 0, set to 1", impl); }
        /* a gadget in the hands (impl +0x74 = 2: the map with the GPS) is sent like a weapon, by its archetype name;
         * FUN_10129090(impl) = the gadget component in the hands. Only gadgets.Equipped.*: grenades and molotovs are
         * gadgets too (gadgets.Grenades.*) and stay "" (a burning molotov given to the avatar is not wanted) */
        if (!cur && impl && *(int *)(impl + 0x74) == 2) cur = ((gcur_t)(g_base + 0x129090))(impl);
        if (cur != g_tx_wcur) {
            int gadget = impl && *(int *)(impl + 0x74) == 2 && cur;
            char code[96];
            void *wh = cur ? *(void **)((BYTE *)cur + 8) : NULL;
            g_tx_wcur = cur; g_tx_weap[0] = 0;
            if (wh && !IsBadReadPtr(wh, 8)) {
                snprintf(code, sizeof code, "__out = tostring(GetEntityName('%llu'))", *(unsigned long long *)wh);
                lua_eval(code, g_tx_weap, sizeof g_tx_weap);
                if (!strcmp(g_tx_weap, "nil")) g_tx_weap[0] = 0;
            }
            if (gadget && strncmp(g_tx_weap, "gadgets.Equipped.", 17)) { logf_("tx: gadget '%s' in hands, sent as none", g_tx_weap); g_tx_weap[0] = 0; }
            logf_("tx: weapon in hands now '%s' (%p)", g_tx_weap, cur);
        }
    }
    if (now - g_tx_lastlog >= 1000) {
        g_tx_lastlog = now;
        logf_("tx: vel (%.2f %.2f %.2f) aim (%.3f %.3f | %.3f %.3f) stance %u mode %u flag %u",
              np_dq(m + 0x70, 15), np_dq(m + 0x84, 15), np_dq(m + 0x98, 15),
              np_dq(m + 0xAC, 360), np_dq(m + 0xC0, 360), np_dq(m + 0xD4, 360), np_dq(m + 0xE8, 360), m[0x104], m[0x11C], m[0x110]);
    }
}

/* put a clone of the repository prototype for key {k0, profile, pose} into a beautifier slot of the entity
 * (+0x2C base, +0x28 main); 0xFFFFFFFF in the key means "none" (the game's value at E2C55C). Returns the new one. */
static void *np_slot(BYTE *obj, int slot, unsigned k0, unsigned k1, unsigned k2)
{
    void *bc, *pawn, *repo, *proto, *old, *nb;
    unsigned key[3], none = *(unsigned *)(g_base + 0xE2C55C);
    bc = ((np_getcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4));
    pawn = ((np_getcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
    repo = ((np_factory_t)(g_base + 0xD4710))();
    if (!bc || !pawn || !repo) { logf_("avatar np: beautifier comp %p pawn %p repository %p", bc, pawn, repo); return NULL; }
    key[0] = k0 == 0xFFFFFFFFu ? none : k0; key[1] = k1 == 0xFFFFFFFFu ? none : k1; key[2] = k2 == 0xFFFFFFFFu ? none : k2;
    proto = ((np_find_t)(g_base + 0xD3DB0))(repo, key);
    if (!proto) { logf_("avatar np: no beautifier prototype for %08x %08x %08x", key[0], key[1], key[2]); return NULL; }
    old = *(void **)((BYTE *)bc + slot);
    if (old) { ((np_vf0_t)(*(void ***)old)[0x88 / 4])(old); ((np_vfdel_t)(*(void ***)old)[0])(old, 1); }
    nb = ((np_vfclone_t)(*(void ***)proto)[0x78 / 4])(proto);
    *(void **)((BYTE *)bc + slot) = nb;
    if (nb) { ((np_vfbind_t)(*(void ***)nb)[0x8C / 4])(nb, pawn, bc); ((np_vf0_t)(*(void ***)nb)[0x84 / 4])(nb); }
    logf_("avatar np: slot +%02x <- prototype %p (vt %08x) for %08x %08x %08x, new %p (old %p)", slot, proto, *(unsigned *)proto,
          key[0], key[1], key[2], nb, old);
    return nb;
}

/* swap the avatar's base beautifier (slot +0x2C) for a clone of the {network} prototype; returns the new one */
static void *np_beaut(BYTE *obj)
{
    return np_slot(obj, 0x2C, 0x608487bc, 0xFFFFFFFFu, 0xFFFFFFFFu);
}

/* attach the net component, give it the ThirdParty pieces and swap the base beautifier; returns the memento */
static BYTE *np_setup(unsigned long long id)
{
    void *holder = NULL, *nb;
    BYTE *obj = entity_obj(id, &holder), *comp, *mem;
    if (holder) (*(int *)((BYTE *)holder + 8))--;
    if (!obj) return NULL;
    /* network archetypes (PawnPlayerNetwork) already carry a CPawnNetworkComponent (vtable RVA E1AE00): reuse it */
    comp = NULL;
    {
        void **cs = *(void ***)(obj + 0x9C);
        int k, n = *(int *)(obj + 0xA0);
        for (k = 0; cs && k < n && k < 64; k++)
            if (cs[k] && !IsBadReadPtr(cs[k], 4) && *(DWORD *)cs[k] == (DWORD)(g_base + 0xE1AE00)) { comp = cs[k]; break; }
    }
    if (comp) logf_("avatar np: reusing the archetype's net component %p (memento %p)", comp, *(void **)(comp + 0x170));
    else {
        comp = ((np_factory_t)(g_base + 0x40840))();
        if (!comp) return NULL;
        ((np_addcomp_t)(g_base + 0x4E0D80))(obj, comp);
    }
    mem = *(BYTE **)(comp + 0x170);
    if (!mem) mem = ((np_factory_t)(g_base + 0x40110))();
    if (!mem) return NULL;
    *(unsigned *)(comp + 0x40) = 1; comp[0x44] = 1; *(unsigned *)(comp + 0x164) = 1; *(BYTE **)(comp + 0x170) = mem;
    /* NetPlayer sets the pawn's first counter (health, at CCountersComponentGO +0x44: value +0x10, max +0x14) from
     * memento +0x13C / +0x14C every frame; the defaults (1 of 1) kill it, so start from the pawn's own values */
    {
        BYTE *cc = ((np_getcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDF9A8)), *hc;
        g_av_hp = 100.0f; g_av_hpmax = 100;
        if (cc && !IsBadReadPtr(cc + 0x44, 4) && (hc = *(BYTE **)(cc + 0x44)) && !IsBadReadPtr(hc, 0x18)) {
            g_av_hp = *(float *)(hc + 0x10); g_av_hpmax = (unsigned)*(float *)(hc + 0x14);
            if (g_av_hp < 1.0f || g_av_hpmax < 1) { g_av_hp = 100.0f; g_av_hpmax = 100; }
        }
        *(float *)(mem + 0x13C) = g_av_hp; mem[0x134] = 1;
        *(unsigned *)(mem + 0x14C) = g_av_hpmax; mem[0x148] = 1;
        logf_("avatar np: health %.0f of %u", g_av_hp, g_av_hpmax);
    }
    {
        /* start at the peer's position (the avatar was spawned there); the stand-in peer has no real height, so then
         * keep the pawn's own */
        float sp[3];
        sp[0] = g_remote.pos[0] + g_av_off[0]; sp[1] = g_remote.pos[1] + g_av_off[1];
        sp[2] = g_av_fake ? *(float *)(obj + 0x68) : g_remote.pos[2];
        np_pos(mem + 4, sp);
        np_pos(mem + 0x1A4, sp);
    }
    g_av_comp = comp;
    nb = np_beaut(obj);
    logf_("avatar np: comp %p memento %p, base beautifier %p", comp, mem, nb);
    return mem;
}

/* MP-flag window for the avatar's main beautifier. FUN_100abb40 (third-person update, vf+0x7C) copies the desired
 * state into the actual one; with the global MP flag ([DAT_11645a74]+4) the actual velocity becomes the desired one,
 * without it (single player) it is limited by the physics' current velocity, so a remote-driven pawn can never speed
 * up past a walk. The avatar's main beautifier gets a private vtable copy whose update slots (vf+0x7C, vf+0x80) run
 * with that flag set for the duration of the call only. */
static void npc_flags_pre(BYTE *mb);
static void *g_mf_vt[64], *g_mf_orig7c, *g_mf_orig80, *g_mf_obj;
static int g_mf_on = 1;
static void __attribute__((thiscall)) mf_call(void *orig, void *self, float dt)
{
    BYTE *mp = *(BYTE **)(g_base + 0x1645A74);
    BYTE old = 0;
    if (mp && g_mf_on) { old = mp[4]; mp[4] = 1; }
    npc_flags_pre((BYTE *)self);
    ((void (__attribute__((thiscall)) *)(void *, float))orig)(self, dt);
    if (mp && g_mf_on) mp[4] = old;
    npc_anim_apply(self);
}
static void __attribute__((thiscall)) mf_hook7c(void *self, float dt) { mf_call(g_mf_orig7c, self, dt); }
static void __attribute__((thiscall)) mf_hook80(void *self, float dt) { mf_call(g_mf_orig80, self, dt); }
static void mf_install(BYTE *bc)
{
    void *mb = bc ? *(void **)(bc + 0x28) : NULL;
    if (!mb || *(void ***)mb == g_mf_vt || IsBadReadPtr(*(void **)mb, sizeof g_mf_vt)) return;
    if (*(unsigned *)mb != (unsigned)(g_base + 0xE172E8)) return; /* only CPawnBeautifierThird */
    if (!g_mf_orig7c) {
        /* one vtable copy for the class, shared by every remote-driven pawn (avatar, NPC puppets) */
        memcpy(g_mf_vt, *(void **)mb, sizeof g_mf_vt);
        g_mf_orig7c = g_mf_vt[0x7C / 4]; g_mf_orig80 = g_mf_vt[0x80 / 4];
        g_mf_vt[0x7C / 4] = (void *)mf_hook7c; g_mf_vt[0x80 / 4] = (void *)mf_hook80;
    }
    *(void ***)mb = g_mf_vt; g_mf_obj = mb;
    logf_("remote pawn: main beautifier %p updates now run with the MP flag (velocity follows the packet)", mb);
}

/* every 500 ms: check that the avatar still runs NetPlayer in the base slot (+0x2C) with the memento in the applier
 * role; log the beautifier slots and role bytes when they change, and put NetPlayer back if something replaced it */
static void np_watch(void)
{
    static unsigned last[6];
    static DWORD lastfix;
    void *holder = NULL;
    BYTE *obj = entity_obj(g_av_id, &holder), *bc, *c = g_av_comp;
    unsigned cur[6], npvt = (unsigned)(g_base + 0xE16E98);
    if (holder) (*(int *)((BYTE *)holder + 8))--;
    if (!obj || !c) return;
    bc = ((np_getcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4));
    if (!bc) return;
    mf_install(bc);
    cur[0] = *(void **)(bc + 0x28) ? **(unsigned **)(bc + 0x28) : 0;
    cur[1] = *(void **)(bc + 0x2C) ? **(unsigned **)(bc + 0x2C) : 0;
    cur[2] = bc[0x14];
    cur[3] = *(unsigned *)(c + 0x15C) | *(unsigned *)(c + 0x160) << 8 | *(unsigned *)(c + 0x164) << 16;
    cur[4] = *(unsigned *)(c + 0x170);
    cur[5] = *(unsigned *)(obj + 0x70);
    if (memcmp(cur, last, sizeof cur)) {
        logf_("npwatch: main slot vt %08x, base slot vt %08x%s, enabled %u, roles %06x, memento %08x (ours %p), entity flags %08x",
              cur[0], cur[1], cur[1] == npvt ? " (NetPlayer)" : "", cur[2], cur[3], cur[4], g_av_mem, cur[5]);
        memcpy(last, cur, sizeof cur);
    }
    if ((cur[1] != npvt || cur[4] != (unsigned)g_av_mem || *(unsigned *)(c + 0x164) != 1) && GetTickCount() - lastfix > 3000) {
        lastfix = GetTickCount();
        *(unsigned *)(c + 0x164) = 1; *(BYTE **)(c + 0x170) = g_av_mem;
        if (cur[1] != npvt) logf_("npwatch: NetPlayer was replaced, reinstalled %p", np_beaut(obj));
        else logf_("npwatch: restored the applier role and memento");
    }
}

/* fire one shot of the avatar's current weapon the way the MP fire-message handler FUN_100ef8c0 does for a remote
 * pawn: DesiredData (pawn comp +0x140) +6 |= 0x20 (remote fire), the fire request {part -1, -1, ids -1, point,
 * muzzle offset} + mode into the weapon (FUN_1012f130), the weapon's fire method vf+0x80(pawn comp), then the pawn
 * event 0x121ADE93 (vf+0x78 -> FUN_1029da10) */
static void av_fire(const float *point, const float *off, int mode)
{
    typedef void *(__fastcall *inv_t)(void *pawn);
    typedef void *(__attribute__((thiscall)) *cur_t)(void *inv);
    typedef void (__attribute__((thiscall)) *req_t)(void *weapon, unsigned *req, int mode);
    typedef void (__attribute__((thiscall)) *fire_t)(void *weapon, void *pawn);
    typedef void *(__attribute__((thiscall)) *tags_t)(void *pawn);
    typedef void (__attribute__((thiscall)) *ev_t)(void *tags, unsigned ev);
    static unsigned fired;
    void *holder = NULL, *pawn, *inv, *wc, *tags;
    BYTE *obj = entity_obj(g_av_id, &holder);
    unsigned req[10];
    if (holder) (*(int *)((BYTE *)holder + 8))--;
    pawn = obj ? ((np_getcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C)) : NULL;
    inv = pawn ? ((inv_t)(g_base + 0x7E140))(pawn) : NULL;
    wc = inv ? ((cur_t)(g_base + 0x127DA0))(inv) : NULL;
    if (!wc) return;
    {
        /* log the avatar's weapon object state fields. It used to get a private vtable copy here too (research: counting
         * its shot-method calls); that one shared buffer was put on the machete and then refilled for the pistol while
         * the machete object kept pointing at it; copy A crashed (FUN_10110470) on the next pistol shot, and without the
         * copy the same weapon swaps and shots ran without a crash */
        BYTE *y = *(BYTE **)((BYTE *)wc + 0x24);
        if (y && fired < 200) logf_("avfire state: y %p +18 %d +1c %d +20 %d +24 %d +28 %d +2c %d +5a %u, [y+4]+bc %d", y, *(int *)(y + 0x18),
                                    *(int *)(y + 0x1C), *(int *)(y + 0x20), *(int *)(y + 0x24), *(int *)(y + 0x28), *(int *)(y + 0x2C), y[0x5A],
                                    *(void **)(y + 4) ? *(int *)(*(BYTE **)(y + 4) + 0xBC) : -1);
    }
    ((BYTE *)pawn)[0x140 + 6] |= 0x20;
    req[0] = req[1] = req[2] = req[3] = 0xFFFFFFFFu;
    memcpy(&req[4], point, 12); memcpy(&req[7], off, 12);
    ((req_t)(g_base + 0x12F130))(wc, req, mode);
    {
        unsigned before = g_xh_calls;
        if (g_av_directfire == 1) ((fire_t)(*(void ***)wc)[0x80 / 4])(wc, pawn);
        if (fired < 200 && g_av_directfire == 1) logf_("avfire: vf+0x80 made %u shot call(s)", g_xh_calls - before);
    }
    tags = ((tags_t)(*(void ***)pawn)[0x78 / 4])(pawn);
    if (tags) ((ev_t)(g_base + 0x29DA10))(tags, 0x121ADE93u);
    if (++fired <= 200) logf_("avfire %u: weapon %p, avatar shot-method calls so far %u", fired, wc, g_xh_calls);
}

/* a puppet's shot: its AI is paused, so nothing pulls the trigger on the joiner. Same calls as av_fire. Damage stays the
 * host's: the stim of this bullet on our player is dropped in st_hook, the hit comes as NSHT. */
/* a puppet whose body layer has no move state (T-pose: its clips are not loaded here) must not fire: the shots came from
 * the weapon on its back */
static int npc_layer0_ok(BYTE *obj)
{
    const BYTE *v = npc_animvars(obj);
    int ms0 = v ? *(const int *)(v - 0x10 + 0x220) : -1;
    return ms0 > 0;
}
static void npc_fire(BYTE *obj, const float *point)
{
    typedef void *(__fastcall *inv_t)(void *pawn);
    typedef void *(__attribute__((thiscall)) *cur_t)(void *inv);
    typedef void (__attribute__((thiscall)) *req_t)(void *weapon, unsigned *req, int mode);
    typedef void (__attribute__((thiscall)) *fire_t)(void *weapon, void *pawn);
    typedef void *(__attribute__((thiscall)) *tags_t)(void *pawn);
    typedef void (__attribute__((thiscall)) *ev_t)(void *tags, unsigned ev);
    static const float off[3] = { 0, 0, 1.5f };
    void *pawn = ((np_getcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C)), *inv, *wc, *tags;
    unsigned req[10];
    inv = pawn ? ((inv_t)(g_base + 0x7E140))(pawn) : NULL;
    wc = inv ? ((cur_t)(g_base + 0x127DA0))(inv) : NULL;
    if (!wc) return;
    req[0] = req[1] = req[2] = req[3] = 0xFFFFFFFFu;
    memcpy(&req[4], point, 12); memcpy(&req[7], off, 12);
    if (g_npcfirevar & 2) ((req_t)(g_base + 0x12F130))(wc, req, 0);
    /* no direct weapon fire (vf+0x80): on puppets it crashed the joiner 60 ms later in a worker (Dunia+61F293), 3 of 3 */
    tags = ((tags_t)(*(void ***)pawn)[0x78 / 4])(pawn);
    if (tags && (g_npcfirevar & 1)) ((ev_t)(g_base + 0x29DA10))(tags, 0x121ADE93u);
}

/* per tick: position (with the test offset), velocity from consecutive packets, yaw for aim/body, fire origin/dir */
static int g_av_dock;            /* 1: the avatar is shown at a place relative to our player (cradled or carried) */
static float g_av_dockp[4];      /* forward, left, up (m), turn (degrees) */
static void av_dock(float *p, float *yaw)
{
    void *h = NULL;
    unsigned long long of = g_av_dock == 2 ? g_av_id : g_net_id;      /* 2: where it is, the clip alone moves it */
    BYTE *me = of ? entity_obj(of, &h) : NULL;
    float x, y, n;
    if (h) (*(int *)((BYTE *)h + 8))--;
    if (!me) return;
    x = *(float *)(me + 0x40); y = *(float *)(me + 0x44); n = sqrtf(x * x + y * y);      /* row 1 = forward */
    if (n < 0.1f) return;
    x /= n; y /= n;
    p[0] = *(float *)(me + 0x60) + x * g_av_dockp[0] - y * g_av_dockp[1];
    p[1] = *(float *)(me + 0x64) + y * g_av_dockp[0] + x * g_av_dockp[1];
    p[2] = *(float *)(me + 0x68) + g_av_dockp[2];
    *yaw = atan2f(y, x) * 57.29578f - 90.0f + g_av_dockp[3];
    while (*yaw < 0) *yaw += 360.0f;
    while (*yaw >= 360.0f) *yaw -= 360.0f;
}
static void np_tick(DWORD now)
{
    float dyaw = 0;
    float p[3], yaw, dx = g_remote.dir[0], dy = g_remote.dir[1], n = sqrtf(dx * dx + dy * dy);
    BYTE *m = g_av_mem;
    int k, logged = 0;
    p[0] = g_remote.pos[0] + g_av_off[0]; p[1] = g_remote.pos[1] + g_av_off[1]; p[2] = g_remote.pos[2];
    if (g_av_fake) {
        /* the stand-in peer has no real height: keep the avatar's own (terrain) height */
        void *holder = NULL;
        BYTE *obj = entity_obj(g_av_id, &holder);
        if (obj) p[2] = *(float *)(obj + 0x68);
        if (holder) (*(int *)((BYTE *)holder + 8))--;
    }
    /* packets come in bunches through the relay, so the velocity is timed by the sender's sequence numbers
     * (20 per second) and low-passed. Every frame the memento gets the last packet's position extrapolated along
     * that velocity (at most 0.25 s ahead), so NetPlayer sees a target moving continuously at the speed it is told;
     * after 300 ms without news the velocity decays. */
    if (g_remote.seq != g_av_lastseq) {
        unsigned ds = g_remote.seq - g_av_lastseq;
        if (g_rx_ext.valid && !g_av_fake) {
            /* the peer's game reports its own physics velocity: use it as is (position-derived velocity overshoots
             * when the relay delivers packets in bunches) */
            for (k = 0; k < 3; k++) {
                unsigned bits = *(unsigned *)(m + 0x80 + 0x14 * k);
                g_av_vel[k] = (bits && bits < 32) ? g_rx_ext.vel[k] * 15.0f / (float)((1u << bits) - 1) : 0;
            }
        } else if (g_av_lastseq && ds > 0 && ds < 40) {
            float dt = ds * 0.05f;
            for (k = 0; k < 3; k++) {
                float v = (p[k] - g_av_lastpos[k]) / dt;
                v = v > 10.0f ? 10.0f : v < -10.0f ? -10.0f : v;
                g_av_vel[k] += (v - g_av_vel[k]) * 0.5f;
            }
        } else g_av_vel[0] = g_av_vel[1] = g_av_vel[2] = 0;
        if (g_dn_vmode == 2) {          /* carrying us he is held back by hand, his body still reports its full speed */
            float l = sqrtf(g_av_vel[0] * g_av_vel[0] + g_av_vel[1] * g_av_vel[1]);
            if (l > g_dn_cspeed && g_dn_cspeed > 0) { g_av_vel[0] *= g_dn_cspeed / l; g_av_vel[1] *= g_dn_cspeed / l; }
        }
        memcpy(g_av_lastpos, p, sizeof p); g_av_lastseq = g_remote.seq; g_av_lastt = now;
    } else if (now - g_av_lastt > 300)
        for (k = 0; k < 3; k++) g_av_vel[k] *= 0.8f;
    {
        /* lead: 0.25 s for the position-derived velocity, 0.1 s with the game's own velocity */
        float ahead = (now - g_av_lastt) / 1000.0f, maxa = g_rx_ext.valid && !g_av_fake ? 0.1f : 0.25f;
        if (ahead > maxa) ahead = maxa;
        for (k = 0; k < 3; k++) p[k] = g_av_lastpos[k] + g_av_vel[k] * ahead;
    }
    if (g_av_dock) { av_dock(p, &dyaw); g_av_vel[0] = g_av_vel[1] = g_av_vel[2] = 0; }
    {
        /* a door (cinematic beautifier E16AD0) or a vehicle swaps the main beautifier; the new standard one needs the MP
         * flag at once, not at the next 500 ms check: until then the avatar slid out of the door without walking */
        static DWORD mf_t;
        if (now - mf_t >= 50) {
            void *hd = NULL;
            BYTE *ao = entity_obj(g_av_id, &hd), *bc;
            if (hd) (*(int *)((BYTE *)hd + 8))--;
            mf_t = now;
            if (ao && (bc = ((np_getcomp_t)(g_base + 0x4E2CC0))(ao, (void *)(g_base + 0xFDEAD4)))) mf_install(bc);
        }
    }
    if (now - g_av_lastlog >= 500) {
        /* measurements: how far the pawn is from the written target, and both speeds */
        void *holder = NULL;
        logged = 1;
        np_watch();
        BYTE *obj = entity_obj(g_av_id, &holder);
        if (obj) {
            float *ep = (float *)(obj + 0x60), d = sqrtf((ep[0] - p[0]) * (ep[0] - p[0]) + (ep[1] - p[1]) * (ep[1] - p[1]) + (ep[2] - p[2]) * (ep[2] - p[2]));
            float sp = (g_av_lastt && now > g_av_lastlog) ? sqrtf((ep[0] - g_av_logpos[0]) * (ep[0] - g_av_logpos[0]) + (ep[1] - g_av_logpos[1]) * (ep[1] - g_av_logpos[1])) / ((now - g_av_lastlog) / 1000.0f) : 0;
            logf_("avnp: dist %.2f m, packet speed %.2f, pawn speed %.2f, seq %u, age %lu ms", d,
                  sqrtf(g_av_vel[0] * g_av_vel[0] + g_av_vel[1] * g_av_vel[1]), sp, g_remote.seq, (unsigned long)(now - g_av_lastt));
            memcpy(g_av_logpos, ep, sizeof g_av_logpos);
        }
        if (holder) (*(int *)((BYTE *)holder + 8))--;
        g_av_lastlog = now;
    }
    np_pos(m + 4, p);
    if (g_rx_ext.valid && !g_av_fake) {
        /* the peer sent its game-encoded fields: copy them as the net layer would (same quantization on both sides) */
        static const int aimf[4] = { 0xAC, 0xC0, 0xD4, 0xE8 };
        if (g_av_kp > 0) {
            /* velocity = the peer's game velocity + kp * (target - avatar) in the ground plane, every frame: NetPlayer only
             * adds the position error once it exceeds 1.5 m, so the pawn lags behind and then jumps; clamp 9 m/s */
            void *holder = NULL;
            BYTE *obj = entity_obj(g_av_id, &holder);
            float v[3], hv;
            for (k = 0; k < 3; k++) v[k] = g_av_vel[k];
            if (obj) { v[0] += g_av_kp * (p[0] - *(float *)(obj + 0x60)); v[1] += g_av_kp * (p[1] - *(float *)(obj + 0x64)); }
            if (holder) (*(int *)((BYTE *)holder + 8))--;
            hv = sqrtf(v[0] * v[0] + v[1] * v[1]);
            if (hv > 9.0f) { v[0] *= 9.0f / hv; v[1] *= 9.0f / hv; }
            for (k = 0; k < 3; k++) np_q(m + 0x70 + 0x14 * k, v[k] > 14.9f ? 14.9f : v[k] < -14.9f ? -14.9f : v[k], 15.0f);
        } else
            for (k = 0; k < 3; k++) { *(int *)(m + 0x78 + 0x14 * k) = g_rx_ext.vel[k]; m[0x74 + 0x14 * k] = 1; }
        for (k = 0; k < 4; k++) { *(int *)(m + aimf[k] + 8) = g_rx_ext.aim[k]; m[aimf[k] + 4] = 1; }
        if (g_av_dock) { np_q(m + 0xAC, 0, 360.0f); np_q(m + 0xC0, dyaw, 360.0f); np_q(m + 0xD4, 0, 360.0f); np_q(m + 0xE8, dyaw, 360.0f); }
        m[0x104] = g_rx_ext.s104; m[0x100] = 1;
        m[0x11C] = g_rx_ext.s11c; m[0x118] = 1;      /* 1 = crouched */
        m[0x110] = g_rx_ext.s110; m[0x10C] = 1;
        {
            /* fire block, as the NetPlayer writer fills it from CWeaponEventFireBullet: part +0x1A0 (-1), point
             * (impact) +0x1A4, target id +0x218/+0x21C (-1: ids are not shared between PCs), muzzle offset +0x220
             * (muzzle - pawn, scale 3), mode +0x264. The applier hands it to the current weapon every frame; on a new
             * bullet we write it and keep it for 120 ms, then put back what the memento had before the first one. */
            static int idle_saved, idle_part, idle_mode;
            static DWORD shot_t;
            if (g_rx_shot_seq != g_av_shot_seq) {
                float d[3];
                if (!idle_saved) { idle_saved = 1; idle_part = *(int *)(m + 0x1A0); idle_mode = *(int *)(m + 0x264);
                    logf_("avshot: memento fire block before the first bullet: part %d mode %d ids %08x %08x", idle_part, idle_mode,
                          *(unsigned *)(m + 0x218), *(unsigned *)(m + 0x21C)); }
                g_av_shot_seq = g_rx_shot_seq; shot_t = now;
                for (k = 0; k < 3; k++) d[k] = g_rx_shot_t[k] > 2.99f ? 2.99f : g_rx_shot_t[k] < -2.99f ? -2.99f : g_rx_shot_t[k];
                {
                    /* the point is where the peer's bullet stopped, i.e. on a surface; the replayed trace ended there and,
                     * with the position rounding, often just short of it (a shot at the ground at our feet left no dust
                     * on the other PC): carry the point 0.5 m on along muzzle -> point */
                    void *hd = NULL;
                    BYTE *ao = entity_obj(g_av_id, &hd);
                    if (hd) (*(int *)((BYTE *)hd + 8))--;
                    if (ao) {
                        float v[3], n;
                        for (k = 0; k < 3; k++) v[k] = g_rx_shot_p[k] - (*(float *)(ao + 0x60 + 4 * k) + d[k]);
                        n = sqrtf(v[0] * v[0] + v[1] * v[1] + v[2] * v[2]);
                        if (n > 0.05f && n < 500.0f) for (k = 0; k < 3; k++) g_rx_shot_p[k] += v[k] / n * 0.5f;
                    }
                }
                *(int *)(m + 0x1A0) = -1; m[0x19C] = 1;
                *(unsigned *)(m + 0x218) = 0xFFFFFFFFu; *(unsigned *)(m + 0x21C) = 0xFFFFFFFFu; m[0x214] = 1;
                np_pos(m + 0x1A4, g_rx_shot_p);
                for (k = 0; k < 3; k++) np_q(m + 0x220 + 0x14 * k, d[k], 3.0f);
                *(int *)(m + 0x264) = g_rx_shot_mode; m[0x260] = 1;
                if (g_av_directfire) av_fire(g_rx_shot_p, d, g_rx_shot_mode);
                if (g_av_shot_seq < 200)
                    logf_("avshot %u: point (%.2f %.2f %.2f) muzzle offset (%.2f %.2f %.2f) mode %d", g_av_shot_seq, g_rx_shot_p[0], g_rx_shot_p[1],
                          g_rx_shot_p[2], d[0], d[1], d[2], g_rx_shot_mode);
            } else if (shot_t && now - shot_t > 120) {
                shot_t = 0;
                *(int *)(m + 0x1A0) = idle_part; m[0x19C] = 1;
                *(int *)(m + 0x264) = idle_mode; m[0x260] = 1;
            }
        }
        if (logged) /* once per 500 ms metrics line */
            logf_("avnp ext: vel (%.2f %.2f %.2f) aim (%.1f %.1f) stance %u mode %u flag %u", np_dq(m + 0x70, 15), np_dq(m + 0x84, 15),
                  np_dq(m + 0x98, 15), np_dq(m + 0xAC, 360), np_dq(m + 0xC0, 360), m[0x104], m[0x11C], m[0x110]);
    } else {
    for (k = 0; k < 3; k++) np_q(m + 0x70 + 0x14 * k, g_av_vel[k], 15.0f);
    if (n > 0.5f) {
        dx /= n; dy /= n;
        yaw = atan2f(dy, dx) * 57.29578f + g_av_yawoff;
        while (yaw < 0) yaw += 360.0f;
        while (yaw >= 360.0f) yaw -= 360.0f;
        np_q(m + 0xAC, 0, 360.0f); np_q(m + 0xC0, yaw, 360.0f);
        np_q(m + 0xD4, 0, 360.0f); np_q(m + 0xE8, yaw, 360.0f);
        np_pos(m + 0x1A4, p);
        np_q(m + 0x220, dx, 3.0f); np_q(m + 0x234, dy, 3.0f); np_q(m + 0x248, 0, 3.0f);
    }
    }
    *(float *)(m + 0x13C) = g_av_hp; *(unsigned *)(m + 0x14C) = g_av_hpmax;
}

static int av_valid(void)
{
    return g_av_mat && g_av_body != g_body && !IsBadWritePtr(g_av_mat, 0x40) && !IsBadReadPtr(g_av_body, 4) && *(unsigned *)g_av_body == (unsigned)(g_base + RVA_BODY_VTABLE);
}

static BYTE *g_tgt_aag;     /* defined with tgtav below */
static void av_remove(void)
{
    char code[128], out[64];
    /* NPC updates later in this frame still took the freed agent as the player: the host crashed (D+96AB88) when the
     * peer left during a fight */
    g_tgt_aag = NULL;
    if (g_av_id) {
        snprintf(code, sizeof code, "RemoveEntity('%llu') __out = 'removed'", g_av_id);
        lua_eval(code, out, sizeof out);
        logf_("avatar %llu removed: %s", g_av_id, out);
    }
    av_forget();
}

/* drop our avatar state without touching the world: after a load (our own game over or reloading a save) the world is
 * rebuilt and the avatar entity is gone, but its id stayed set, so no new avatar was spawned and the peer stayed
 * invisible here while it saw us */
static BYTE *g_st_obj[2];   /* defined with the stim hooks below */
static void av_forget(void)
{
    g_st_obj[0] = NULL; g_tgt_aag = NULL;
    g_av_id = 0; g_av_body = g_av_mat = NULL; g_av_have = 0; av_compass(0);
    memset(g_av_wc, 0, sizeof g_av_wc);
    ply_del("avatar forgotten");
    g_av_mem = NULL; g_av_comp = NULL; g_av_npstate = 0; g_av_weap[0] = 0; g_av_lastseq = 0; g_av_smhave = 0;
}

/* ---- stims (damage events) ----
 * Damage reaches an entity as a "Stim" event (class vtable RVA E11ECC, ctor FUN_1050f580, 0x94 bytes): type +0x48,
 * amount +0x58, flags +0x5C, two entity handles +0x3C / +0x40 (handle: id +0, refcount +8, object +0xC), two vectors
 * +0x7C / +0x88. KillPawnAgent sends one {type 3, 100000, 0x40} through the entity's event method vf+0x20.
 * stimlog <avatar|me|id>: the entity gets a private vtable copy (with the RTTI slot in front) whose vf+0x20 logs every
 * event; stims are dumped field by field. Slot 0 = avatar, 1 = local player. */
/* hit sync (on by default, "hitsync 0|1"): hits between players are decided by the shooter's window. A damage stim on
 * the avatar from our own player goes to the peer as a HIT packet; there it becomes a base Stim (built like
 * KillPawnAgent does) on the local player with the avatar as source. The avatar's replayed shots no longer hurt the
 * local player: stims on it whose source is the avatar are dropped. */
#define HIT_MAGIC 0x31544948u
#pragma pack(push, 1)
typedef struct { unsigned magic, seq; int type, amount; unsigned flags, part, w60; float pos[3]; unsigned subvt, tail[8]; } HitPkt;
#pragma pack(pop)
/* NPC hits (npcsync): slot 2 is one vtable copy shared by the synced NPCs. On the joiner a stim on a puppet whose
 * source is our player goes to the host as NHIT (with the NPC id) and still lands locally (hit reaction); the host
 * applies it to its NPC with the avatar as source and drops the avatar's replayed shots at NPCs. Health and death then
 * come back with the NPC packets. */
#define NHIT_MAGIC 0x3154484Eu
#pragma pack(push, 1)
typedef struct { HitPkt h; unsigned long long npc; } NpcHitPkt;
#pragma pack(pop)
static unsigned g_hit_tx, g_hit_rx, g_hit_blocked, g_nhit_tx, g_nhit_rx, g_nhit_blocked, g_nsht_tx, g_nsht_rx, g_nsht_blocked;
static void *g_st_vt[3][257], *g_st_orig[3];
static BYTE *g_st_obj[2];
static unsigned long long g_st_id[2];
static unsigned g_st_n[3], g_st_other[3];
static unsigned long long npc_id_of(BYTE *obj);
static int npc_is_synced(unsigned long long id);
static int npc_shot_ok(BYTE *obj, int pull);
/* NPC shots at players are decided on the host as well: a stim on the avatar whose source is a synced NPC goes to the
 * joiner as NSHT (hit + the host's NPC id) and lands on the joiner's player with the puppet as source; the puppets'
 * own replayed shots at the joiner's player are dropped there. */
#define NSHT_MAGIC 0x5448534Eu
static unsigned long long st_hid(BYTE *h) { return h && !IsBadReadPtr(h, 8) ? *(unsigned long long *)h : 0; }
/* an event's name: MSVC std::string at +0xC (inline buffer up to 15 chars, size +0x1C, capacity +0x20) */
static const char *st_name(BYTE *ev)
{
    unsigned cap = *(unsigned *)(ev + 0x20), len = *(unsigned *)(ev + 0x1C);
    const char *s = cap > 15 ? *(const char **)(ev + 0xC) : (const char *)(ev + 0xC);
    if (len > 64 || !s || IsBadReadPtr(s, len + 1) || s[len]) return "?";
    return s;
}
static void st_pack(HitPkt *hp, BYTE *ev, unsigned evt)
{
    hp->type = *(int *)(ev + 0x48); hp->amount = *(int *)(ev + 0x58);
    hp->flags = *(unsigned *)(ev + 0x5C); hp->part = *(unsigned *)(ev + 0x44); hp->w60 = *(unsigned *)(ev + 0x60);
    memcpy(hp->pos, ev + 0x64, sizeof hp->pos); hp->subvt = evt - (unsigned)g_base;
    /* bullet stims (vtable RVA E119A4, 0xB4 bytes) carry 0x20 more bytes after the base */
    if (hp->subvt == 0xE119A4 && !IsBadReadPtr(ev, 0xB4)) memcpy(hp->tail, ev + 0x94, sizeof hp->tail); else memset(hp->tail, 0, sizeof hp->tail);
}
/* our player is within r metres (ground plane) of the avatar */
static int av_near_me(float r)
{
    void *h1 = NULL, *h2 = NULL;
    BYTE *a = entity_obj(g_av_id, &h1), *m = entity_obj(g_net_id, &h2);
    int touch = 0;
    if (a && m) {
        float dx = *(float *)(a + 0x60) - *(float *)(m + 0x60), dy = *(float *)(a + 0x64) - *(float *)(m + 0x64);
        touch = dx * dx + dy * dy < r * r;
    }
    if (h1) (*(int *)((BYTE *)h1 + 8))--;
    if (h2) (*(int *)((BYTE *)h2 + 8))--;
    return touch;
}
/* ground-plane distance from our player to the avatar, -1 if either is missing */
static float av_dist_me(void)
{
    void *h1 = NULL, *h2 = NULL;
    BYTE *a = g_av_id ? entity_obj(g_av_id, &h1) : NULL, *m = entity_obj(g_net_id, &h2);
    float d = -1;
    if (a && m) { float dx = *(float *)(a + 0x60) - *(float *)(m + 0x60), dy = *(float *)(a + 0x64) - *(float *)(m + 0x64); d = sqrtf(dx * dx + dy * dy); }
    if (h1) (*(int *)((BYTE *)h1 + 8))--;
    if (h2) (*(int *)((BYTE *)h2 + 8))--;
    return d;
}
/* the entity object of an id, without keeping a reference */
static BYTE *entity_obj_peek(unsigned long long id)
{
    void *h = NULL;
    BYTE *o = id ? entity_obj(id, &h) : NULL;
    if (h) (*(int *)((BYTE *)h + 8))--;
    return o;
}
static int __attribute__((thiscall)) st_hook(BYTE *self, BYTE *ev)
{
    int s = *(void ***)self == &g_st_vt[1][1] ? 1 : *(void ***)self == &g_st_vt[2][1] ? 2 : 0;
    unsigned evt = ev && !IsBadReadPtr(ev, 0x24) ? *(unsigned *)ev : 0;
    const char *nm = evt ? st_name(ev) : "";
    if (!strcmp(nm, "IsUsable")) evt = 0;
    if (s == 1 && g_av_id && evt && g_colllog && evt - (unsigned)g_base == 0xE130A0 && !IsBadReadPtr(ev, 0x9C) && ++g_coll_seen <= 60)
    {
        BYTE *h3c = *(BYTE **)(ev + 0x3C), *srco = h3c && !IsBadReadPtr(h3c, 0x10) ? *(BYTE **)(h3c + 0xC) : NULL;
        void *ha = NULL; BYTE *avo = entity_obj(g_av_id, &ha);
        if (ha) (*(int *)((BYTE *)ha + 8))--;
        logf_("bump: collision stim on us: src %llu (obj %p, avatar obj %p) inst %llu +98 %llu (avatar %llu, us %llu) amount %d, avatar %.1f m", st_hid(h3c), srco, avo,
              st_hid(*(BYTE **)(ev + 0x40)), st_hid(*(BYTE **)(ev + 0x98)), g_av_id, g_net_id, *(int *)(ev + 0x58), av_dist_me());
    }
    /* collision stims (class E130A0, ctor FUN_100682f0, sent by FUN_10510850 to the bodies through this entity event
     * slot; source +0x3C = what we hit, +0x98 = us). Bumping into the avatar cost 5-16 HP with a pain shout and pose.
     * Every such stim (A/B 2026-11-18, colllog) named as source the same town NPC 2054725516363054349, 24 m away, never
     * the avatar (cause unknown: the avatar's capsule is reported as another pawn). A source farther than 5 m cannot
     * touch us; with the avatar within 1.2 m that is the avatar, so the stim is dropped here, before damage and the
     * pain reaction. Real hits by vehicles and NPCs come from next to us and are unchanged; pvpimpact 1 keeps all.
     * Type 4 is taken for perception by the bump filter below, which is why that one (2026-10-30) missed it. */
    if ((s == 1 || (s == 0 && self == entity_obj_peek(g_av_id))) && g_av_id && !g_pvpimpact && evt - (unsigned)g_base == 0xE130A0 && !IsBadReadPtr(ev, 0x9C) && av_near_me(1.2f)) {
        BYTE *h3c = *(BYTE **)(ev + 0x3C), *so = h3c && !IsBadReadPtr(h3c, 0x10) ? *(BYTE **)(h3c + 0xC) : NULL;
        BYTE *me = self;   /* the receiver: our player, or the avatar (its pain reaction showed on the peer's screen) */
        float d2 = 1e9f;
        if (so && me && !IsBadReadPtr(so + 0x60, 12)) {
            float dx = *(float *)(so + 0x60) - *(float *)(me + 0x60), dy = *(float *)(so + 0x64) - *(float *)(me + 0x64), dz = *(float *)(so + 0x68) - *(float *)(me + 0x68);
            d2 = dx * dx + dy * dy + dz * dz;
        }
        if (d2 > 25.0f) {
            static unsigned n;
            if (++n <= 50) logf_("bump: collision %s dropped (amount %d, named source %llu %.0f m away)", s ? "on us next to the avatar" : "on the avatar next to us", *(int *)(ev + 0x58), st_hid(h3c), sqrtf(d2));
            return 0;
        }
    }
    if (s == 2 && evt && g_npcev_left > 0) {
        /* npcev: what the NPCs get, to find what starts their idle actions (flask, smoke) on the host */
        g_npcev_left--;
        logf_("npcev %llu: %s (vt rva %x)", npc_id_of(self), nm, evt - (unsigned)g_base);
    }
    if (s == 2 && g_npcnofire && g_npc_role == 2 && (!strcmp(nm, "PullTrigger") || !strcmp(nm, "start_shoot") || !strcmp(nm, "WeaponFireBullet"))) return 0;
    if (s == 2 && (!strcmp(nm, "PullTrigger") || !strcmp(nm, "start_shoot") || !strcmp(nm, "WeaponFireBullet")) && !npc_shot_ok(self, nm[0] == 'P')) return 0;
    if (!strcmp(nm, "Stims") && !IsBadReadPtr(ev, 0x94)) {
        unsigned long long src = st_hid(*(BYTE **)(ev + 0x3C));
        /* explosions (crossbow bolts, grenades) come with the projectile as source and the shooter as instigator */
        unsigned long long inst = st_hid(*(BYTE **)(ev + 0x40));
        unsigned long long by = src == g_net_id || inst == g_net_id ? g_net_id : src;
        unsigned long long byav = g_av_id && (src == g_av_id || inst == g_av_id) ? g_av_id : src;
        /* impact stims (type 7, the base stim class E1C120 that physics collisions and AI melee use) from our player on
         * the avatar: the two bodies touching gave 6 damage a time on the other PC (owner: "damage on collision"); not
         * sent unless pvpimpact 1. Bullets (type 3, E119A4) and explosions are unchanged. */
        if (g_hitsync && s == 0 && by == g_net_id && !g_pvpimpact && *(int *)(ev + 0x48) == 7 && evt - (unsigned)g_base == 0xE1C120) {
            static unsigned n;
            if (++n <= 50) logf_("hit: impact on the avatar not sent (type 7, amount %d) - player collisions do no damage", *(int *)(ev + 0x58));
        } else
        if (g_hitsync && s == 0 && by == g_net_id && *(int *)(ev + 0x58) && g_ns != INVALID_SOCKET) {
            HitPkt hp;
            st_pack(&hp, ev, evt);
            hp.magic = HIT_MAGIC; hp.seq = ++g_hit_tx;
            sendto(g_ns, (char *)&hp, sizeof hp, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
            if (g_hit_tx <= 50) logf_("hit %u: we hit the avatar (type %d, amount %d, flags %x, part %08x, sub rva %x, tail %08x %08x %08x %08x %08x %08x %08x %08x) -> sent",
                                      g_hit_tx, hp.type, hp.amount, hp.flags, hp.part, hp.subvt, hp.tail[0], hp.tail[1], hp.tail[2], hp.tail[3], hp.tail[4], hp.tail[5], hp.tail[6], hp.tail[7]);
        }
        if (g_hitsync && s == 2 && g_npc_role == 2 && by == g_net_id && *(int *)(ev + 0x58) && g_ns != INVALID_SOCKET) {
            NpcHitPkt nk;
            st_pack(&nk.h, ev, evt);
            nk.h.magic = NHIT_MAGIC; nk.h.seq = ++g_nhit_tx; nk.npc = npc_id_of(self);
            if (nk.npc) sendto(g_ns, (char *)&nk, sizeof nk, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
            if (g_nhit_tx <= 50) logf_("npc hit %u: we hit NPC %llu (type %d, amount %d, part %08x, %s) -> sent to the host", g_nhit_tx, nk.npc, nk.h.type, nk.h.amount, nk.h.part, src == g_net_id ? "direct" : "as instigator");
        }
        if (g_hitsync && s == 2 && g_npc_role == 1 && byav && byav == g_av_id) {
            if (++g_nhit_blocked <= 50) logf_("npc hit: dropped the avatar's replayed stim on NPC %llu (amount %d) - the joiner's window decides", npc_id_of(self), *(int *)(ev + 0x58));
            return 0;
        }
        /* type 4 stims are perception ("seen/heard", amount 0-1): they stay local; the rest is damage */
        int dmg = *(int *)(ev + 0x48) != 4 && *(int *)(ev + 0x58);
        /* joiner: a puppet's health and death come from the host (NPC1). Damage on a puppet from anything but our player
         * (the other puppets' replayed bullets, the host avatar's replayed shots, explosions) landed here as well, so a
         * puppet could die on the joiner while its NPC lived on: A/B 2026-12-16, NPC 2051447990538732583 lay dead on B
         * for 2.5 min while on A it fought on and hit B 6 times. Dropped; our player's hits still land (hit reaction)
         * and go to the host above. pupdmg 1 keeps them. */
        if (g_hitsync && s == 2 && g_npc_role == 2 && dmg && by != g_net_id && !g_pupdmg) {
            static unsigned n;
            if (++n <= 50) logf_("npc hit: dropped local damage on puppet %llu (type %d, amount %d, src %llu, inst %llu) - the host decides", npc_id_of(self), *(int *)(ev + 0x48), *(int *)(ev + 0x58), src, inst);
            return 0;
        }
        if (g_hitsync && s == 0 && g_npc_role == 1 && dmg && src && src != g_net_id && npc_is_synced(src) && g_ns != INVALID_SOCKET) {
            NpcHitPkt nk;
            st_pack(&nk.h, ev, evt);
            nk.h.magic = NSHT_MAGIC; nk.h.seq = ++g_nsht_tx; nk.npc = src;
            sendto(g_ns, (char *)&nk, sizeof nk, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
            if (g_nsht_tx <= 50) logf_("npc shot %u: NPC %llu hit the avatar (type %d, amount %d, part %08x) -> sent to the joiner", g_nsht_tx, src, nk.h.type, nk.h.amount, nk.h.part);
        }
        if (g_hitsync && s == 1 && g_npc_role == 2 && dmg && src && npc_is_synced(src)) {
            if (++g_nsht_blocked <= 50) logf_("npc shot: dropped puppet %llu's own stim on us (amount %d) - the host decides", src, *(int *)(ev + 0x58));
            return 0;
        }
        if (s == 1 && dmg && g_av_id && (!src || src == g_net_id) && av_near_me(1.5f)) {
            /* damage with no other attacker while the avatar touches us: the avatar's pawn is driven by velocity toward
             * the peer's position and the physics resolved the overlap by throwing our player (the host died this way
             * snagging on the joiner's body several times); dropped. Own grenades this close to the avatar count too. */
            static unsigned n;
            if (++n <= 50) logf_("bump: dropped damage on us next to the avatar (type %d, amount %d, flags %x, src %llu)", *(int *)(ev + 0x48), *(int *)(ev + 0x58), *(unsigned *)(ev + 0x5C), src);
            return 0;
        }
        if (s == 1 && dmg) {
            static unsigned n;
            if (++n <= 100) logf_("damage on us: type %d, amount %d, flags %x, src %llu", *(int *)(ev + 0x48), *(int *)(ev + 0x58), *(unsigned *)(ev + 0x5C), src);
        }
        if (g_hitsync && s == 1 && src && src == g_av_id) {
            if (++g_hit_blocked <= 50) logf_("hit: dropped the avatar's own stim on us (type %d, amount %d) - the shooter's window decides", *(int *)(ev + 0x48), *(int *)(ev + 0x58));
            return 0;
        }
        if (s == 1 && dmg) voice_hurt(*(int *)(ev + 0x48), *(int *)(ev + 0x58));
        if (g_st_verbose && ++g_st_n[s] <= 200)
            logf_("stim %u (vt rva %x) -> %s %llu: type %d %d %d %d amount %d / %.2f flags %x src %llu inst %llu bytes %02x%02x%02x%02x%02x i78 %d "
                  "v1 (%.2f %.2f %.2f) v2 (%.2f %.2f %.2f) w %08x %08x %08x %08x %08x", g_st_n[s], evt - (unsigned)g_base, s == 2 ? "npc" : s ? "me" : "avatar", s == 2 ? npc_id_of(self) : g_st_id[s],
                  *(int *)(ev + 0x48), *(int *)(ev + 0x4C), *(int *)(ev + 0x50), *(int *)(ev + 0x54), *(int *)(ev + 0x58), *(float *)(ev + 0x58),
                  *(unsigned *)(ev + 0x5C), st_hid(*(BYTE **)(ev + 0x3C)), st_hid(*(BYTE **)(ev + 0x40)), ev[0x70], ev[0x71], ev[0x72], ev[0x73], ev[0x74],
                  *(int *)(ev + 0x78), *(float *)(ev + 0x7C), *(float *)(ev + 0x80), *(float *)(ev + 0x84), *(float *)(ev + 0x88), *(float *)(ev + 0x8C),
                  *(float *)(ev + 0x90), *(unsigned *)(ev + 0x60), *(unsigned *)(ev + 0x64), *(unsigned *)(ev + 0x68), *(unsigned *)(ev + 0x6C), *(unsigned *)(ev + 0x44));
    } else if (evt && g_st_verbose && ++g_st_other[s] <= 400)
        logf_("event -> %s: %s (vt rva %x)", s == 2 ? "npc" : s ? "me" : "avatar", nm, evt - (unsigned)g_base);
    if (evt == (unsigned)(g_base + 0xE9376C)) {
        /* AI area query (FUN_107ac420): an entity that does not mark the reply (+0x31) must have component FE4090, the
         * game reads its +0x14 unchecked. NPCs spawned here from enemy_archetypes.* can lack it: mark them as skipped. */
        typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
        static unsigned logged;
        int r = ((int (__attribute__((thiscall)) *)(void *, void *))g_st_orig[s])(self, ev);
        if (!ev[0x31] && !((gcomp_t)(g_base + 0x4E2CC0))(self, (void *)(g_base + 0xFE4090))) {
            ev[0x31] = 1;
            if (logged++ < 10) logf_("area query '%s' on %s %llu without component FE4090: marked as skipped (the game would crash)", nm,
                                     s == 2 ? "npc" : s ? "me" : "avatar", s == 2 ? npc_id_of(self) : g_st_id[s]);
        }
        return r;
    }
    return ((int (__attribute__((thiscall)) *)(void *, void *))g_st_orig[s])(self, ev);
}
static void stim_install(unsigned long long id, int slot)
{
    void *hd = NULL;
    BYTE *obj = entity_obj(id, &hd);
    void **vt;
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!obj) { logf_("stimlog: no entity %llu", id); return; }
    vt = *(void ***)obj;
    if (vt == &g_st_vt[slot][1]) return;
    if (g_st_obj[slot] == obj && g_st_orig[slot] && vt[0x20 / 4] != g_st_orig[slot]) { logf_("stimlog: %llu has another event method now, left alone", id); return; }
    if (IsBadReadPtr(vt - 1, sizeof g_st_vt[slot])) { logf_("stimlog: vtable %p not readable", vt); return; }
    memcpy(g_st_vt[slot], vt - 1, sizeof g_st_vt[slot]);
    g_st_orig[slot] = vt[0x20 / 4];
    g_st_vt[slot][1 + 0x20 / 4] = (void *)st_hook;
    *(void ***)obj = &g_st_vt[slot][1];
    g_st_obj[slot] = obj; g_st_id[slot] = id;
    logf_("stimlog: %s %llu object %p vtable %p (rva %x), events now logged", slot ? "me" : "avatar", id, obj, vt, (unsigned)vt - (unsigned)g_base);
}

/* put a synced NPC on the shared NPC vtable copy (slot 2); NPCs of another class are left alone */
static void st_hook_npc(BYTE *obj)
{
    static int warned;
    void **vt = *(void ***)obj;
    if (vt == &g_st_vt[2][1]) return;
    if (!g_st_orig[2]) {
        if (IsBadReadPtr(vt - 1, sizeof g_st_vt[2])) return;
        memcpy(g_st_vt[2], vt - 1, sizeof g_st_vt[2]);
        g_st_orig[2] = vt[0x20 / 4];
        g_st_vt[2][1 + 0x20 / 4] = (void *)st_hook;
        logf_("npc hits: NPC class vtable %p (rva %x) copied", vt, (unsigned)vt - (unsigned)g_base);
    } else if (memcmp(vt, &g_st_vt[2][1], 0x20) || vt[0x20 / 4] != g_st_orig[2]) {
        if (!warned++) logf_("npc hits: NPC %p has another class (vtable rva %x), not hooked", obj, (unsigned)vt - (unsigned)g_base);
        return;
    }
    *(void ***)obj = &g_st_vt[2][1];
}

/* build a stim from a hit packet and hand it to the target's original event method, with srcid (the avatar, or a
 * puppet for NPC shots) as source and instigator */
static void st_deliver(const HitPkt *hp, BYTE *target, void *orig, unsigned long long srcid)
{
    {   /* our player while loading: its counters have no pawn yet (+0x60), the damage code reads it (D+69E920, null) */
        typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
        void *hd = NULL;
        BYTE *me = g_net_id ? entity_obj(g_net_id, &hd) : NULL, *cc;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (me && me == target && (!(cc = ((gcomp_t)(g_base + 0x4E2CC0))(me, (void *)(g_base + 0xFDF9A8))) || !*(void **)(cc + 0x60))) {
            static unsigned n;
            if (n++ < 10) logf_("hit on our player dropped: it has no pawn yet (loading)");
            return;
        }
    }
    typedef void *(__fastcall *ctor_t)(void *ev);
    BYTE ev[0xC0], *nh;
    void *ah = NULL;
    memset(ev, 0, sizeof ev);
    if (hp->subvt == 0xE119A4) {
        ((ctor_t)(g_base + 0x50FFB0))(ev);
        *(unsigned *)ev = (unsigned)(g_base + 0xE119A4);
        memcpy(ev + 0x94, hp->tail, sizeof hp->tail);
        *(unsigned *)(ev + 0xB0) = *(unsigned *)(g_base + 0xE2C55C);
    } else ((ctor_t)(g_base + 0x50F580))(ev);
    *(int *)(ev + 0x48) = hp->type; *(int *)(ev + 0x58) = hp->amount; *(unsigned *)(ev + 0x5C) = hp->flags;
    *(unsigned *)(ev + 0x44) = hp->part; *(unsigned *)(ev + 0x60) = hp->w60; memcpy(ev + 0x64, hp->pos, sizeof hp->pos);
    /* source and instigator = the avatar (one reference each, released by the destructor like the null handles) */
    if (srcid && entity_obj(srcid, &ah) && ah) {
        nh = *(BYTE **)(ev + 0x3C); (*(int *)(nh + 8))--;
        nh = *(BYTE **)(ev + 0x40); (*(int *)(nh + 8))--;
        (*(int *)((BYTE *)ah + 8))++;
        *(void **)(ev + 0x3C) = ah; *(void **)(ev + 0x40) = ah;
    } else if (ah) (*(int *)((BYTE *)ah + 8))--;
    ((int (__attribute__((thiscall)) *)(void *, void *))orig)(target, ev);
    ((ctor_t)(g_base + 0x50E9F0))(ev);
}

/* NHIT on the host: the joiner's player hit this NPC there */
static HitPkt g_alm_tmpl;   /* almsync: the last joiner hit, a template for the alarm kick */
static int g_alm_have;
static void npc_hit_apply(const NpcHitPkt *nk)
{
    void *hd = NULL;
    BYTE *obj;
    if (!g_hitsync || g_npc_role != 1) return;
    obj = entity_obj(nk->npc, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!obj) return;
    {
        /* health before and after: a wounded NPC finished on the joiner stayed alive here (#18) */
        float mx = 0, before = npc_hp(obj, &mx), after;
        if (!g_alm_have || nk->h.subvt != g_alm_tmpl.subvt) {
            /* keep it for the next sessions too (bin\coop_alm_tmpl.bin): a joiner's first shot can be a miss */
            char path[MAX_PATH];
            FILE *f;
            GetModuleFileNameA(g_self, path, MAX_PATH);
            strcpy(strrchr(path, '\\') + 1, "coop_alm_tmpl.bin");
            if ((f = fopen(path, "wb"))) { fwrite(&nk->h, sizeof nk->h, 1, f); fclose(f); }
        }
        g_alm_tmpl = nk->h; g_alm_have = 1;
        /* npchitsrc 2: while the host's town is calm the hit comes from our player (that raises the alarm: hits from the
         * avatar left the town calm); once it is alarmed, from the avatar, so the NPC turns on the one who shoots it */
        unsigned long long src = g_npchitsrc == 1 ? g_net_id : g_av_id;
        if (g_npchitsrc == 2) {
            BYTE *g = *(BYTE **)(g_base + 0x1607408), *s = g && !IsBadReadPtr(g + 0xC, 4) ? *(BYTE **)(g + 0xC) : NULL;
            src = s && !IsBadReadPtr(s + 0x198, 1) && s[0x198] ? g_av_id : g_net_id;
        }
        st_deliver(&nk->h, obj, *(void ***)obj == &g_st_vt[2][1] ? g_st_orig[2] : (*(void ***)obj)[0x20 / 4], src);
        after = npc_hp(obj, &mx);
        if (++g_nhit_rx <= 400) logf_("npc hit %u: the joiner hit NPC %llu (type %d, amount %d, part %08x) -> applied as %s, hp %.0f -> %.0f of %.0f", nk->h.seq, nk->npc, nk->h.type, nk->h.amount, nk->h.part, src == g_av_id ? "the avatar" : "our player", before, after, mx);
    }
}

/* a HIT from the peer: the peer's player hit our avatar there, so our player takes it here. Bullet hits are rebuilt as
 * the bullet stim class (ctor FUN_1050ffb0, vtable RVA E119A4, "none" at +0xB0, the sender's 0x20-byte tail); a base
 * Stim with type 3 read past its end left the player's health at -inf. */
static void hit_apply(const HitPkt *hp)
{
    void *hd = NULL;
    BYTE *me;
    if (!g_hitsync || !g_st_orig[1]) return;
    me = entity_obj(g_net_id, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!me || *(void ***)me != &g_st_vt[1][1]) return;
    /* an impact from an older peer (see pvpimpact) */
    if (!g_pvpimpact && hp->type == 7 && hp->subvt == 0xE1C120) { logf_("hit %u: the peer's impact on us ignored (amount %d)", hp->seq, hp->amount); return; }
    st_deliver(hp, me, g_st_orig[1], g_av_id);
    voice_hurt(hp->type, hp->amount);
    if (++g_hit_rx <= 50) logf_("hit %u: the peer hit us (type %d, amount %d, flags %x, part %08x, sub rva %x) -> applied", hp->seq, hp->type, hp->amount, hp->flags, hp->part, hp->subvt);
}

/* keep the event hooks on the avatar and on our player (both get new objects after a respawn) */
/* host: the avatar's own agent (coop.PawnPlayerAI) must not move it; only its presence for the other agents' perception counts */
static void av_agent_pause(void)
{
    static BYTE *paused;
    typedef void *(__attribute__((thiscall)) *gc_t)(void *ent, void *key);
    void *hd = NULL;
    BYTE *obj, *comp, *agent;
    if (g_npc_role != 1 || !g_avai || !g_av_id) return;
    obj = entity_obj(g_av_id, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!obj) return;
    comp = ((gc_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFE4090));
    agent = comp ? *(BYTE **)(comp + 0x14) : NULL;
    if (!agent || agent == paused || !*(BYTE **)(agent + 0x268)) return;
    ((void (__attribute__((thiscall)) *)(void *, char))(*(void ***)agent)[0x164 / 4])(agent, 1);
    paused = agent;
    logf_("avatar: its agent %p paused", agent);
}

static void cf_tick(DWORD now);

static void hit_tick(DWORD now)
{
    av_agent_pause();
    cf_tick(now);
    static DWORD last;
    void *hd = NULL;
    BYTE *o;
    if (!g_hitsync || now - last < 1000) return;
    last = now;
    if (g_av_id && (o = entity_obj(g_av_id, &hd)) && *(void ***)o != &g_st_vt[0][1]) stim_install(g_av_id, 0);
    if (hd) { (*(int *)((BYTE *)hd + 8))--; hd = NULL; }
    if (g_net_id && (o = entity_obj(g_net_id, &hd)) && *(void ***)o != &g_st_vt[1][1]) stim_install(g_net_id, 1);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
}

/* ---- NPC sync (npcsync host <radius> | join | off) ----
 * host: every 100 ms the AI pawns within the radius (CPawnAgent scan, no players) are encoded by the game's own
 * ThirdParty encoder (FUN_100a6ec0) into a private memento each and sent as one NPC packet.
 * join: each NPC in the packet becomes a puppet once: its agent's AI is paused (agent vf+0x164(1), what the scripted AI
 * mode does for all agents), and it gets the avatar treatment (pawn net component, ThirdParty memento in the applier
 * role, NetPlayer base beautifier, MP-flag window on the third-person main beautifier); afterwards the host's
 * fields are written into its memento every frame. Health travels too, so a kill on the host kills the puppet. */
#define NPC_MAGIC 0x3143504Eu
#define NPC_MAX 64   /* 24 filled up in a town fight: reinforcements past it never reached the joiner (#10) */
#pragma pack(push, 1)
typedef struct { unsigned long long id; float pos[3]; int vel[3], aim[4]; unsigned char s104, s11c, s110, pad; float hp, hpmax; unsigned pulls; float shot[3]; unsigned char ast, ast2, zk, zf; } NpcEnt;   /* ast/ast2: the AI agent's combat state +0x274/+0x278 (town alarm) */
typedef struct { unsigned magic, seq, count, total; unsigned long long zone; NpcEnt e[NPC_MAX]; } NpcPkt;   /* total: bit 31 = the host's town alarm; zone: its id (status +0x1A0) */   /* count in this datagram, total in the host's list */
#pragma pack(pop)
static struct { unsigned long long id; BYTE *mem, *obj; unsigned shots, fires, bseen, pseen, fired; BYTE lastfire; void *wcur; int wmode; char wname[64]; unsigned wcat; DWORD wsent; unsigned lastact, animhash; DWORD animsent; } g_nh[NPC_MAX];
static int g_nh_n;
/* cflog 0|1 (research, ceasefire): the player's ceasefire status ([[D+1607408]+0xC]: +0x198 "attacked from a ceasefire
 * zone", +0x199, +0x1A0 zone id; FUN_1095d5a0 sets it each tick from the NPC agents) and, on the host, per NPC agent
 * (and the avatar's) the combat state +0x274 (2..5 count), zone kind +0x998 and zone flags +0x99C (FUN_1095fd00);
 * logged on change */
static void cf_tick(DWORD now)
{
    typedef void *(__attribute__((thiscall)) *gc_t)(void *ent, void *key);
    static DWORD last;
    static BYTE ps[2]; static unsigned long long pz;
    static struct { unsigned long long id; int st, zk, zf; } prev[NPC_MAX + 1];
    BYTE *g, *s;
    int i;
    if ((!g_cflog && !g_cfav && !g_almsync) || now - last < 50) return;
    last = now;
    g = *(BYTE **)(g_base + 0x1607408);
    s = g && !IsBadReadPtr(g + 0xC, 4) ? *(BYTE **)(g + 0xC) : NULL;
    /* cfav: while the host's town is alarmed (+0x198), the avatar's agent is taken out of the ceasefire zone (zone
     * kind 0, flag 0x02 clear: FUN_109605a0(1)), so the NPCs fight it as they do outside towns */
    if (g_cfav && g_npc_role == 1 && g_av_id && s && !IsBadReadPtr(s + 0x198, 1)) {
        typedef void *(__attribute__((thiscall)) *gc0_t)(void *ent, void *key);
        static int was;
        void *hd = NULL;
        BYTE *o = entity_obj(g_av_id, &hd), *cp, *ag = NULL;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (o && (cp = ((gc0_t)(g_base + 0x4E2CC0))(o, (void *)(g_base + 0xFE4090)))) ag = *(BYTE **)(cp + 0x14);
        if (ag && !IsBadReadPtr(ag + 0x998, 8)) {
            if (s[0x198] && *(int *)(ag + 0x99C) != -1 && (ag[0x99C] & 2)) { *(int *)(ag + 0x998) = 0; ag[0x99C] &= ~2; }
            if (s[0x198] != was) logf_("cfav: host town alarm %d -> %d, avatar zone flags now %02x", was, s[0x198], ag[0x99C]);
            was = s[0x198];
        }
        /* cfav 2 (experiment): the host's NPC agents leave the ceasefire zone too while the town is alarmed, so they
         * fight as at a guard post outside towns (where they did shoot the avatar) */
        if (g_cfav >= 2 && s[0x198]) {
            static DWORD lastlog;
            int k, nc = 0;
            for (k = 0; k < g_nh_n; k++) {
                void *h3 = NULL;
                BYTE *o3 = entity_obj(g_nh[k].id, &h3), *c3, *a3;
                if (h3) (*(int *)((BYTE *)h3 + 8))--;
                if (!o3 || !(c3 = ((gc0_t)(g_base + 0x4E2CC0))(o3, (void *)(g_base + 0xFE4090)))) continue;
                a3 = *(BYTE **)(c3 + 0x14);
                if (!a3 || IsBadReadPtr(a3 + 0x998, 8)) continue;
                if (*(int *)(a3 + 0x99C) != -1 && (*(int *)(a3 + 0x998) || (a3[0x99C] & 2))) { *(int *)(a3 + 0x998) = 0; a3[0x99C] &= ~2; nc++; }
            }
            if (nc && now - lastlog > 2000) { lastlog = now; logf_("cfav 2: %d NPC agents taken out of the ceasefire zone", nc); }
        }
    }
    /* almsync: B's ceasefire breaks at B's own shot (even a miss); the host only sees hits, and a first hit that kills
     * puts no NPC into combat there, so the host's town stayed calm 6-24 s. The joiner sends ALM1 when its alarm rises;
     * the host, if still calm, gives the living NPC nearest to the avatar a 1-point hit from its player, made from the
     * last joiner hit, every 2 s until its own alarm is up (at most 15 s) */
    if (g_almsync && s && !IsBadReadPtr(s + 0x198, 1)) {
        static BYTE jprev;
        static DWORD lastkick;
        static DWORD jlast;
        if (g_npc_role == 1) {
            static BYTE hprev;
            static DWORD hlast;
            g_alm_host = s[0x198] != 0; g_alm_zone = *(unsigned long long *)(s + 0x1A0);
            /* the host's alarm goes out at once (and twice more 100 ms apart), not only with the next NPC packet */
            if (s[0x198] && (!hprev || (now - hlast >= 100 && now - hlast < 400)) && g_ns != INVALID_SOCKET) {
                struct { unsigned magic, seq; unsigned long long zone; } hk = { 0x314D4C41u, 2, *(unsigned long long *)(s + 0x1A0) };
                sendto(g_ns, (char *)&hk, sizeof hk, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
                if (!hprev) { hlast = now; logf_("almsync: host town alarm up -> told the joiner"); }
            }
            if (!s[0x198]) hlast = 0;
            hprev = s[0x198];
        }
        /* joiner: hold the flag while the host reports its town alarmed (the game's recount here can drop it) */
        if (g_npc_role == 2 && g_alm_host && !s[0x198]) alm_set(g_alm_zone_rx);
        /* repeated every 500 ms while the host still reports a calm town: one lost datagram must not leave it calm */
        if (g_npc_role == 2 && ((s[0x198] && (!jprev || (!g_alm_host && now - jlast >= 500))) || g_alm_force) && g_ns != INVALID_SOCKET) {
            g_alm_force = 0; jlast = now;
            struct { unsigned magic, seq; unsigned long long zone; } pk = { 0x314D4C41u, 1, *(unsigned long long *)(s + 0x1A0) };
            sendto(g_ns, (char *)&pk, sizeof pk, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
            if (!jprev) logf_("almsync: our town alarm is up -> told the host");
        }
        if (g_npc_role == 2) jprev = s[0x198];
        if (g_npc_role == 1 && g_alm_pending && !g_alm_have) {
            char path[MAX_PATH];
            FILE *f;
            GetModuleFileNameA(g_self, path, MAX_PATH);
            strcpy(strrchr(path, '\\') + 1, "coop_alm_tmpl.bin");
            if ((f = fopen(path, "rb"))) { if (fread(&g_alm_tmpl, sizeof g_alm_tmpl, 1, f) == 1) { g_alm_have = 1; logf_("almsync: hit template loaded from %s", path); } fclose(f); }
        }
        if (g_npc_role == 1 && g_alm_pending) {
            /* at least one kick even when alm_set already raised the flag: without an NPC in combat the game's next
             * recount drops it again */
            if ((s[0x198] && g_alm_kicks) || (int)(now - g_alm_pending) > 15000) { logf_("almsync: host alarm %s", s[0x198] ? "up" : "still down after 15 s, giving up"); g_alm_pending = 0; g_alm_kicks = 0; }
            else if (g_alm_have && (now - lastkick >= 500 || !g_alm_kicks)) {
                void *ha = NULL;
                BYTE *av = g_av_id ? entity_obj(g_av_id, &ha) : NULL, *best = NULL;
                unsigned long long bid = 0;
                float bd = 60.0f * 60.0f;
                if (ha) (*(int *)((BYTE *)ha + 8))--;
                for (i = 0; av && i < g_nh_n; i++) {
                    void *hd = NULL;
                    BYTE *o = entity_obj(g_nh[i].id, &hd);
                    float mx = 0, dx, dy;
                    if (hd) (*(int *)((BYTE *)hd + 8))--;
                    if (!o || npc_hp(o, &mx) <= 0) continue;
                    dx = *(float *)(o + 0x60) - *(float *)(av + 0x60); dy = *(float *)(o + 0x64) - *(float *)(av + 0x64);
                    if (dx * dx + dy * dy < bd) { bd = dx * dx + dy * dy; best = o; bid = g_nh[i].id; }
                }
                lastkick = now;
                if (best) {
                    HitPkt k = g_alm_tmpl;
                    k.amount = 1;
                    st_deliver(&k, best, *(void ***)best == &g_st_vt[2][1] ? g_st_orig[2] : (*(void ***)best)[0x20 / 4], g_net_id);
                    logf_("almsync: kicked NPC %llu (%.0f m from the avatar) with a 1-point hit", bid, sqrtf(bd));
                    g_alm_kicks++;
                }
            }
        }
    }
    if (!g_cflog) return;
    if (s && !IsBadReadPtr(s + 0x198, 0x10)) {
        unsigned long long z = *(unsigned long long *)(s + 0x1A0);
        if (s[0x198] != ps[0] || s[0x199] != ps[1] || z != pz) {
            logf_("cflog player: attacked-from-zone %d -> %d, +0x199 %d -> %d, zone %016llx", ps[0], s[0x198], ps[1], s[0x199], z);
            ps[0] = s[0x198]; ps[1] = s[0x199]; pz = z;
        }
    }
    if (g_npc_role != 1) return;
    for (i = 0; i <= g_nh_n && i <= NPC_MAX; i++) {
        unsigned long long id = i < g_nh_n ? g_nh[i].id : g_av_id;
        void *hd = NULL;
        BYTE *obj, *comp, *ag;
        int st, zk, zf;
        if (!id) continue;
        obj = entity_obj(id, &hd);
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (!obj) continue;
        comp = ((gc_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFE4090));
        ag = comp ? *(BYTE **)(comp + 0x14) : NULL;
        if (!ag || IsBadReadPtr(ag + 0x274, 4) || IsBadReadPtr(ag + 0x998, 8)) continue;
        st = *(int *)(ag + 0x274); zk = *(int *)(ag + 0x998); zf = ag[0x99C];
        if (prev[i].id == id && prev[i].st == st && prev[i].zk == zk && prev[i].zf == zf) continue;
        logf_("cflog %s %llu: state %d, zone kind %d, zone flags %02x, at (%.0f %.0f)", i < g_nh_n ? "npc" : "avatar", id, st, zk, zf,
              *(float *)(obj + 0x60), *(float *)(obj + 0x64));
        prev[i].id = id; prev[i].st = st; prev[i].zk = zk; prev[i].zf = zf;
    }
}

static BYTE g_npc_this[0x40];
/* lid: the local entity id when the NPC had to be spawned here (the host's id is unknown to this world) */
static struct { unsigned long long id, lid; BYTE *agent, *comp, *mem, *obj; int state, nospawn, gone; NpcEnt e; DWORD last, req; unsigned shots, fires, supp, av[0x70]; int avok; BYTE *mb; void *wcur; int wmode; char wname[64], hw[64]; unsigned wcat, hcat, lastact; int hset, wtries, ownact, respawn; DWORD wfix; } g_np[NPC_MAX];
static int g_np_n;

/* scan for CPawnAgents (vtable RVA EC5078, agent+4 = pawn holder), calling back with id, entity, agent; spread over many
 * calls: each reads at most `budget` bytes of committed read-write memory and continues where the last one stopped (a
 * full pass at once took ~280 ms, a visible hitch); returns 1 when a pass has just been completed. The AI manager's
 * array (*(DAT_11607408 + 0xC) +0x68/+0x6C, what EnableScriptedAIMode walks) holds other objects (vtable EC40D0, no
 * agent pointers in their first 0x300 bytes), so this stays a memory scan. */
/* vt / hoff: object vtable RVA and the offset of its entity holder pointer (0 = CPawnAgent EC5078, +4) */
typedef struct { BYTE *p, *c; int busy; unsigned vt, hoff; } IncScan;
/* the game's own list of CPawnAgents (what FUN_1095d5a0 walks for the ceasefire): AI world [D+1607608], class map at +0x44
 * (FUN_10172730 = find, header node [+0x54]), key = the CPawnAgent class id [D+16549A0]; the found node's list end is
 * [node+0x20], entries are {next, prev, ?, agent}. agentlist 0 goes back to the memory scan. Returns the count, -1 = none */
static int agent_list_walk(void (*cb)(unsigned long long id, BYTE *obj, BYTE *agent, void *ctx), void *ctx)
{
    typedef void (__attribute__((thiscall)) *find_t)(void *map, BYTE **out, unsigned *key);
    BYTE *w = *(BYTE **)(g_base + 0x1607608), *node = NULL, *end, *p;
    unsigned key, vt = (unsigned)(g_base + 0xEC5078);
    int n = 0, guard = 0;
    if (!w || IsBadReadPtr(w + 0x44, 0x14) || IsBadReadPtr((void *)(g_base + 0x16549A0), 4)) return -1;
    key = *(unsigned *)(g_base + 0x16549A0);
    if (!key) return -1;
    ((find_t)(g_base + 0x172730))(w + 0x44, &node, &key);
    if (!node || node == *(BYTE **)(w + 0x54) || IsBadReadPtr(node + 0x20, 4)) return -1;
    end = *(BYTE **)(node + 0x20);
    if (!end || IsBadReadPtr(end, 4)) return -1;
    for (p = *(BYTE **)end; p && p != end && guard < 8192; p = *(BYTE **)p, guard++) {
        BYTE *ag, *holder, *obj;
        if (IsBadReadPtr(p, 0x10)) return n ? n : -1;
        ag = *(BYTE **)(p + 0xC);
        if (!ag || IsBadReadPtr(ag, 8) || *(unsigned *)ag != vt) continue;
        holder = *(BYTE **)(ag + 4);
        if (!holder || IsBadReadPtr(holder, 16) || !(obj = *(BYTE **)(holder + 0xC)) || IsBadReadPtr(obj, 0xA4)) continue;
        n++;
        cb(*(unsigned long long *)holder, obj, ag, ctx);
    }
    return n;
}
static int npc_hp_alive(BYTE *obj) { float mx = 0; return npc_hp(obj, &mx) > 0; }
/* spinlog 0|1: full circles fighting NPCs turn on the spot, every 5 s, with or without the network
 * (a solo fight is the baseline for the spinning NPCs) */
static int g_spinlog;
static struct { unsigned long long id; struct { float y, acc, ext, x0, y0; } c[3]; DWORD t; } g_spn[64];
static unsigned g_spn_c[3], g_spn_ms, g_spn_who;
/* one more sample of an angle: 1 = it closed a circle (360 degrees one way, turning back under 30 ignored, within 1 m) */
static int spin_step(int f, int k, float y, float x, float z, int fresh)
{
    float d, *acc = &g_spn[f].c[k].acc, *ext = &g_spn[f].c[k].ext, dx = x - g_spn[f].c[k].x0, dz = z - g_spn[f].c[k].y0;
    int r = 0, re = 0;
    if (fresh || dx * dx + dz * dz > 1.0f) { *acc = *ext = 0; re = 1; }
    else {
        d = fmodf(y - g_spn[f].c[k].y + 540.0f, 360.0f); if (d < 0) d += 360.0f; d -= 180.0f;
        *acc += d;
        if (*acc * *ext >= 0 && fabsf(*acc) > fabsf(*ext)) *ext = *acc;
        else if (fabsf(*acc - *ext) > 30.0f) { *acc = *ext = *acc - *ext; re = 1; }
        if (fabsf(*acc) >= 360.0f) { r = 1; *acc = *ext = 0; re = 1; }
    }
    if (re) { g_spn[f].c[k].x0 = x; g_spn[f].c[k].y0 = z; }
    g_spn[f].c[k].y = y;
    return r;
}
static void spin_cb(unsigned long long id, BYTE *obj, BYTE *agent, void *ctx)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    typedef void *(__fastcall *inv_t)(void *pawn);
    typedef int (__attribute__((thiscall)) *iget_t)(void *inv);
    typedef void *(__attribute__((thiscall)) *cur_t)(void *inv);
    DWORD now = *(DWORD *)ctx;
    float y = atan2f(*(float *)(obj + 0x34), *(float *)(obj + 0x30)) * 57.29578f, x = *(float *)(obj + 0x60), z = *(float *)(obj + 0x64), wy = 0, wb = 0;
    int i, f = -1, fresh, have = 0, st = IsBadReadPtr(agent, 0x278) ? -1 : *(int *)(agent + 0x274);
    void *pawn, *inv, *cur = NULL;
    BYTE *wh, *wo;
    if (st < 2 || st > 5 || !npc_hp_alive(obj)) return;   /* fighting NPCs only */
    for (i = 0; i < 64; i++) { if (g_spn[i].id == id) { f = i; break; } if (f < 0 && now - g_spn[i].t > 3000) f = i; }
    if (f < 0) return;
    /* the weapon in its hands hangs on the drawn model: its own yaw and the direction to it show what is seen */
    pawn = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
    if (pawn && (inv = ((inv_t)(g_base + 0x7E140))(pawn)) && ((iget_t)(g_base + 0x125F40))(inv) == 1) cur = ((cur_t)(g_base + 0x127DA0))(inv);
    if (cur && (wh = *(BYTE **)((BYTE *)cur + 8)) && !IsBadReadPtr(wh, 0x10) && (wo = *(BYTE **)(wh + 0xC)) && !IsBadReadPtr(wo, 0x70)) {
        wy = atan2f(*(float *)(wo + 0x34), *(float *)(wo + 0x30)) * 57.29578f;
        wb = atan2f(*(float *)(wo + 0x64) - z, *(float *)(wo + 0x60) - x) * 57.29578f;
        have = 1;
    }
    fresh = g_spn[f].id != id || now - g_spn[f].t > 300;
    if (!fresh) { g_spn_ms += now - g_spn[f].t; g_spn_who |= 1u << (f & 31); }
    g_spn_c[0] += spin_step(f, 0, y, x, z, fresh);
    if (have) { g_spn_c[1] += spin_step(f, 1, wy, x, z, fresh); g_spn_c[2] += spin_step(f, 2, wb, x, z, fresh); }
    {
        static unsigned long long one;
        static unsigned nl;
        if (have && (!one || one == id) && nl < 150) { one = id; nl++; logf_("spinlog one %llu: body %.0f weapon %.0f bearing %.0f (%.2f m)", id, y, wy, wb, sqrtf((*(float *)(wo + 0x60) - x) * (*(float *)(wo + 0x60) - x) + (*(float *)(wo + 0x64) - z) * (*(float *)(wo + 0x64) - z))); }
    }
    g_spn[f].id = id; g_spn[f].t = now;
}
static void spin_tick(DWORD now)
{
    static DWORD last, lastlog;
    static unsigned calls;
    if (g_fpscap > 0) {
        static LARGE_INTEGER fq, prev;
        LARGE_INTEGER q;
        if (!fq.QuadPart) { QueryPerformanceFrequency(&fq); }
        for (;;) {
            QueryPerformanceCounter(&q);
            if (q.QuadPart - prev.QuadPart >= fq.QuadPart / g_fpscap) break;
            Sleep((q.QuadPart - prev.QuadPart) * 1000 / fq.QuadPart + 2 < 1000 / g_fpscap ? 1 : 0);
        }
        prev = q; now = GetTickCount();
    }
    calls++;
    if (g_hplock) {
        typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
        void *hd = NULL;
        BYTE *o = entity_obj(g_hplock, &hd), *cc, *hc;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        cc = o ? ((gcomp_t)(g_base + 0x4E2CC0))(o, (void *)(g_base + 0xFDF9A8)) : NULL;
        if (cc && !IsBadReadPtr(cc + 0x44, 4) && (hc = *(BYTE **)(cc + 0x44)) && !IsBadWritePtr(hc + 0x10, 8)) *(float *)(hc + 0x10) = *(float *)(hc + 0x14);
    }
    if (!g_spinlog || now - last < 15) return;
    last = now;
    agent_list_walk(spin_cb, &now);
    if (now - lastlog >= 5000) {
        lastlog = now;
        logf_("spinlog: circles on the spot: body %u, weapon %u, weapon bearing %u; body %.1f per NPC-minute (%.0f NPC-s, %d NPCs); %u calls/s", g_spn_c[0], g_spn_c[1], g_spn_c[2], g_spn_ms ? 60000.0f * g_spn_c[0] / g_spn_ms : 0.0f,
              g_spn_ms / 1000.0f, __builtin_popcount(g_spn_who), calls / 5);
        g_spn_c[0] = g_spn_c[1] = g_spn_c[2] = g_spn_ms = g_spn_who = 0; calls = 0;
    }
}
static void agent_count_cb(unsigned long long id, BYTE *obj, BYTE *agent, void *ctx) { (void)id; (void)obj; (void)agent; (*(int *)ctx)++; }
static int npc_scan_step(IncScan *s, size_t budget, void (*cb)(unsigned long long id, BYTE *obj, BYTE *agent, void *ctx), void *ctx)
{
    static BYTE chunk[0x10000];
    MEMORY_BASIC_INFORMATION mbi;
    unsigned vt = (unsigned)(g_base + (s->vt ? s->vt : 0xEC5078)), ho = s->hoff ? s->hoff : 4;
    size_t done = 0;
    DWORD t0 = GetTickCount();
    LARGE_INTEGER q0, qf;
    unsigned nq = 0, nh = 0;
    int r = 0;
    QueryPerformanceCounter(&q0); QueryPerformanceFrequency(&qf);
    if (!s->vt && g_agentlist == 1 && !budget) { s->busy = 1; s->p = NULL; s->c = NULL; return 0; }   /* the start call: walk on the next step, as the callers expect */
    if (!s->vt && g_agentlist == 1) {
        /* agent scans: walk the game's list in one go instead (a few microseconds); fall back to the scan if it fails */
        static int said;
        int k = agent_list_walk(cb, ctx);
        if (k >= 0) { if (!said++) logf_("agentlist: %d agents from the game's list (memory scan not needed)", k); s->busy = 0; return 1; }
        if (said < 1000) { said = 1000; logf_("agentlist: the game's list was not found - memory scan"); }
    }
    if (!s->busy) { s->busy = 1; s->p = NULL; s->c = NULL; }
    while (done < budget) {
        BYTE *rb, *rend;
        nq++;
        if (VirtualQuery(s->p, &mbi, sizeof mbi) != sizeof mbi) { s->busy = 0; r = 1; break; }
        rb = (BYTE *)mbi.BaseAddress; rend = rb + mbi.RegionSize;
        if (mbi.State == MEM_COMMIT && !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) && (mbi.Protect & PAGE_READWRITE) && mbi.RegionSize < 0x20000000) {
            if (!s->c || s->c < rb || s->c >= rend) s->c = rb;
            while (s->c < rend && done < budget) {
                size_t n = (size_t)(rend - s->c), k;
                if (n > sizeof chunk) n = sizeof chunk;
                if (safe_read(s->c, chunk, n))
                    for (k = 0; k + ho + 4 <= n; k += 4) {
                        BYTE *holder, *obj;
                        if (*(unsigned *)(chunk + k) != vt) continue;
                        holder = *(BYTE **)(chunk + k + ho);
                        if (!holder || IsBadReadPtr(holder, 16) || !(obj = *(BYTE **)(holder + 0xC)) || IsBadReadPtr(obj, 0xA4)) continue;
                        nh++;
                        cb(*(unsigned long long *)holder, obj, s->c + k, ctx);
                    }
                s->c += n; done += n;
                if (g_scanms > 0) {   /* time budget per frame: some ranges read at ~0.3 GB/s (paged out), 16 MB was a 50-80 ms hitch */
                    LARGE_INTEGER q;
                    QueryPerformanceCounter(&q);
                    if ((double)(q.QuadPart - q0.QuadPart) * 1000.0 / (double)qf.QuadPart > (s->vt ? g_scanms * 0.5 : g_scanms)) { budget = 0; break; }
                }
            }
            if (s->c < rend) break;
        }
        s->p = rend; s->c = NULL;
        if ((ULONG_PTR)rend <= (ULONG_PTR)rb) { s->busy = 0; r = 1; break; }
    }
    if (g_perf && GetTickCount() - t0 > 20) {
        static unsigned slow;
        if (slow++ < 200) logf_("perf: scan step (vt %x) %lu ms: %u KB read, %u regions queried, %u callbacks, at %p%s", s->vt, (unsigned long)(GetTickCount() - t0),
                                (unsigned)(done >> 10), nq, nh, s->p, r ? ", pass done" : "");
    }
    return r;
}
static int npc_has_netcomp(BYTE *obj)
{
    void **cs = *(void ***)(obj + 0x9C);
    int k, n = *(int *)(obj + 0xA0);
    for (k = 0; cs && k < n && k < 64; k++) if (cs[k] && !IsBadReadPtr(cs[k], 4) && *(DWORD *)cs[k] == (DWORD)(g_base + 0xE1AE00)) return 1;
    return 0;
}
static struct { unsigned long long id; BYTE *mem, *obj; unsigned shots, fires, bseen, pseen, fired; BYTE lastfire; void *wcur; int wmode; char wname[64]; unsigned wcat; DWORD wsent; unsigned lastact, animhash; DWORD animsent; } g_nb[NPC_MAX];  /* list being built */
static int g_nb_n;
static unsigned long long g_nx[64];  /* ids never synced (buddies) */
static int g_nx_n;
static struct { unsigned long long id; BYTE *agent; void *drv; } g_nagent[64];   /* host: AI agent of a synced NPC and its
                                                                                * state driver (agent vf+0x118; NRE1, NSG1) */
static void npc_host_cb(unsigned long long id, BYTE *obj, BYTE *agent, void *ctx)
{
    /* ctx: our player's and the avatar's ground positions; an NPC near either of them is synced */
    float *me = (float *)ctx, r2 = g_npc_rad * g_npc_rad;
    float ax = *(float *)(obj + 0x60) - me[0], ay = *(float *)(obj + 0x64) - me[1];
    float bx = *(float *)(obj + 0x60) - me[2], by = *(float *)(obj + 0x64) - me[3];
    int i;
    (void)agent;
    if (g_nb_n >= NPC_MAX || id == g_net_id || id == g_av_id || (ax * ax + ay * ay > r2 && bx * bx + by * by > r2) || npc_has_netcomp(obj)) return;
    for (i = 0; i < g_nb_n; i++) if (g_nb[i].id == id) return;
    for (i = 0; i < g_nx_n; i++) if (g_nx[i] == id) return;
    for (i = 0; i < g_nh_n && g_nh[i].id != id; i++) ;
    if (i == g_nh_n) {   /* new to the list: look at its name once */
        /* each player keeps their own buddies (rescue): buddies are not synced */
        char code[96], name[96];
        snprintf(code, sizeof code, "__out = tostring(GetEntityName('%llu'))", id);
        lua_eval(code, name, sizeof name);
        if (!strncmp(name, "buddies.", 8)) { if (g_nx_n < 64) g_nx[g_nx_n++] = id; logf_("npcsync host: %llu is a buddy (%s), not synced", id, name); return; }
    }
    memset(&g_nb[g_nb_n], 0, sizeof g_nb[0]);
    g_nb[g_nb_n].id = id; g_nb[g_nb_n].obj = obj; g_nb_n++;
    {
        int k, free_k = -1;
        for (k = 0; k < 64; k++) { if (g_nagent[k].id == id) break; if (!g_nagent[k].id && free_k < 0) free_k = k; }
        if (k == 64) k = free_k >= 0 ? free_k : (int)(id % 64);
        g_nagent[k].id = id; g_nagent[k].agent = agent;
        /* vf+0x118 reads the pawn at agent+0x268: still 0 for an agent right after a load (Dunia+9600B6 crashed A);
         * the next pass fills it in */
        g_nagent[k].drv = IsBadReadPtr(agent + 0x268, 4) || !*(void **)(agent + 0x268) ? NULL :
            ((void *(__attribute__((thiscall)) *)(void *))(*(void ***)agent)[0x118 / 4])(agent);
    }
}
static float npc_hp(BYTE *obj, float *hpmax)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    BYTE *cc = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDF9A8)), *hc;
    if (cc && !IsBadReadPtr(cc + 0x44, 4) && (hc = *(BYTE **)(cc + 0x44)) && !IsBadReadPtr(hc, 0x18)) { *hpmax = *(float *)(hc + 0x14); return *(float *)(hc + 0x10); }
    *hpmax = 0; return -1;
}
/* animation graph inputs. Idle actions (flask, food, smoke, holstered weapon) are chosen by the AI and reach the
 * animation graph as variables, not through the beautifiers: *(anim component (key FDF190) + 0x1C) + 0x10 + index * 4
 * (setters FUN_1051f460/480/4a0, FUN_10520a20). v58 is the current action (-1 none, 6, 10 seen on the host), v42 is
 * set while it runs, v43/v44/v46 move with it; a puppet sat at v58 = 9 instead. The host sends v00..v6F of each NPC
 * (NANM, 5 times a second); the joiner writes them into its puppet's graph right after the puppet's third-person
 * beautifier update, except the 23 variables that update sets itself from the synced movement (g_anim_own). */
#define NANM_MAGIC 0x4D4E414Eu
#define NANM_VARS 0x70
#pragma pack(push, 1)
typedef struct { unsigned magic; unsigned long long id; unsigned v[NANM_VARS]; } NpcAnimPkt;
#pragma pack(pop)
/* the 23 variables FUN_100ac190 sets from the synced movement stay the puppet's own. Tried: keeping only the 8 that
 * change every frame (v00 v01 v02 v0b v1d v34 v38 v5f) and taking the rest from the host - idle actions still did not
 * play (a host NPC drank, its puppet stood): the variables mirror the action, they do not start it */
static const unsigned char g_anim_own[] = { 0x00, 0x01, 0x02, 0x07, 0x08, 0x0b, 0x14, 0x1d, 0x1f, 0x20, 0x25, 0x26, 0x33, 0x34, 0x38, 0x40,
                                            0x5c, 0x5d, 0x5e, 0x5f, 0x62, 0x65, 0x66 };
/* the animation graph's three layers (MoveLayer 0..2): what the AI and the GO states ask each layer to play ends up
 * as a move state id at +0x220 + layer * 4 of the same block (FUN_1051f500(id, layer, flag, blend) on the anim
 * component writes it through FUN_1027c4f0: id, flag byte +0x274, dirty byte +0x284; FUN_1051f4e0(layer) reads it).
 * mslog 1 logs every change for host NPCs and puppets. */
static int g_mslog;
static struct { unsigned long long id; int ms[3]; } g_msw[128];
static void ms_watch(const char *tag, unsigned long long id, const unsigned *v)
{
    const int *ms = (const int *)((const BYTE *)v - 0x10 + 0x220);
    int i, k, fr = -1;
    if (!g_mslog) return;
    for (i = 0; i < 128; i++) { if (g_msw[i].id == id) break; if (!g_msw[i].id && fr < 0) fr = i; }
    if (i == 128) { if (fr < 0) return; i = fr; g_msw[i].id = id; for (k = 0; k < 3; k++) g_msw[i].ms[k] = 0x7FFFFFFF; }
    for (k = 0; k < 3; k++)
        if (ms[k] != g_msw[i].ms[k]) {
            logf_("ms %s %llu layer %d: %x -> %x (flag %u, blend %.2f; v58 %d)", tag, id, k, g_msw[i].ms[k], ms[k],
                  ((const BYTE *)v - 0x10 + 0x274)[k], ((const float *)((const BYTE *)v - 0x10 + 0x22c))[k], (int)v[0x58]);
            g_msw[i].ms[k] = ms[k];
        }
}
/* ---- NPC move states (NMS1). Whatever the host's AI makes an NPC do (sit, drink, smoke, talk, gesture, react) ends
 * up as these three layer ids; the joiner's puppet (AI paused) asks for nothing and stands. The host sends each NPC's
 * three ids when one changes and every 2 s; the joiner asks its puppet's anim component for the same ones with the
 * game's own request FUN_1051f500. ---- */
#define NMS_MAGIC 0x31534D4Eu      /* "NMS1" */
typedef struct { unsigned magic; unsigned long long id; int ms[3]; } NpcMsPkt;
/* the first tries passed (layer, id): the id went in as a layer index and overwrote the block (+CF7D63, +286F82,
 * +28462D crashes); the AI calls it as (id, layer from FUN_1051f5f0(id), 0, 0.0). Checked on A/B 2026-11-04 with
 * npcanim 2 (owner: puppets calm like the host's and repeat their moves; smart terrain sitting still does not start) */
static int g_nmssync = 1;          /* nmssync 0|1 */
static int g_nmslayers = 3;        /* nmslayers 2|3: layers requested on puppets */
static unsigned g_nms_tx, g_nms_rx, g_nms_set;
static struct { unsigned long long id; int ms[3]; DWORD sent; } g_nms_h[128];    /* host: last sent */
static struct { unsigned long long id; int ms[3], done[3]; int ok, tries[3]; DWORD at[3]; } g_nms_j[128];   /* joiner: last from the host, last requested */
static void nms_host(unsigned long long id, const unsigned *v, DWORD now)
{
    const int *ms = (const int *)((const BYTE *)v - 0x10 + 0x220);
    int i, fr = -1;
    NpcMsPkt k;
    if (!g_nmssync) return;
    for (i = 0; i < 128; i++) { if (g_nms_h[i].id == id) break; if (!g_nms_h[i].id && fr < 0) fr = i; }
    if (i == 128) { if (fr < 0) return; i = fr; g_nms_h[i].id = id; g_nms_h[i].sent = 0; }
    if (!memcmp(g_nms_h[i].ms, ms, sizeof k.ms) && now - g_nms_h[i].sent < 2000) return;
    memcpy(g_nms_h[i].ms, ms, sizeof k.ms); g_nms_h[i].sent = now;
    k.magic = NMS_MAGIC; k.id = id; memcpy(k.ms, ms, sizeof k.ms);
    sendto(g_ns, (char *)&k, sizeof k, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    g_nms_tx++;
}
static void nms_rx(const NpcMsPkt *k)
{
    int i, fr = -1;
    if (g_npc_role != 2) return;
    g_nms_rx++;
    for (i = 0; i < 128; i++) { if (g_nms_j[i].id == k->id) break; if (!g_nms_j[i].id && fr < 0) fr = i; }
    if (i == 128) { if (fr < 0) return; i = fr; g_nms_j[i].id = k->id; }
    if (!g_nms_j[i].ok) { int l; for (l = 0; l < 3; l++) g_nms_j[i].done[l] = 0x7FFFFFFF; }
    memcpy(g_nms_j[i].ms, k->ms, sizeof k->ms); g_nms_j[i].ok = 1;
}
/* ---- NPC movement resources (NDP1). A move state plays only if the CMovementResource holding its clips is in the
 * pawn's CDynamicDeploadComponent container (dep_container): the host's AI adds the ones an action needs (smart
 * terrain: CSmartTerrain +0x158 lists them, FUN_1091bc00; the executor 9AB190 adds the STP's workspace), the paused
 * AI of a puppet never does, so a requested sit id (647-649) was dropped by the guard at 2848F0. The host sends each
 * NPC's CMovementResource ids on change and every 3 s; the joiner adds the missing ones with the game's own
 * FUN_10520a60(&id, container) (resource manager [11606294], type CMovementResource 10FDF168) and requests the
 * layers only once they are loaded. Ones it added and the host dropped are removed 10 s later. ---- */
#define NDP_MAGIC 0x3150444Eu      /* "NDP1" */
#define NDP_MAX 24
typedef struct { unsigned magic; unsigned long long id; unsigned n, ids[NDP_MAX]; int bb[5]; unsigned bbok; unsigned long long mount; } NpcDepPkt;
/* the move state ints on the pawn blackboard that the graph's smart terrain nodes play (CGOStateSmartTerrain,
 * blackboardMoveStateName): 647-649 on layer 0 are generic STP slots, the clip is the id in these. A puppet kept stale
 * ones: it sat with another clip (lifted above the box) and fell back to 4dd. */
static const unsigned g_bb_ms_keys[5] = { 0xBD3C16F5u /* smartterrain_moveStateID */, 0x7F6E3CC1u /* _start_ */,
                                          0x6B68DF22u /* _end_ */, 0xFCC03024u /* _abrutend_ */, 0xE755C0CDu };
/* the int value object of a blackboard entry (value vtable E39578, int at +4): map end node at bb+0x18, entries
 * {next, prev, key, holder}, holder+4 -> value */
static int *bb_int(BYTE *obj, unsigned key)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    typedef BYTE *(__attribute__((thiscall)) *bb_t)(void *pawn);
    BYTE *pawn, *bb, *end, *n, *v;
    int c;
    if (!obj || !(pawn = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C))) || IsBadReadPtr(*(void **)pawn, 0x80)) return NULL;
    if (!(bb = ((bb_t)(*(void ***)pawn)[0x7C / 4])(pawn)) || IsBadReadPtr(bb, 0x20) || !(end = *(BYTE **)(bb + 0x18)) || IsBadReadPtr(end, 4)) return NULL;
    for (n = *(BYTE **)end, c = 0; n && n != end && c < 64; n = *(BYTE **)n, c++) {
        if (IsBadReadPtr(n, 0x10)) return NULL;
        if (*(unsigned *)(n + 8) != key) continue;
        if (IsBadReadPtr(*(BYTE **)(n + 0xC), 8) || !(v = *(BYTE **)(*(BYTE **)(n + 0xC) + 4)) || IsBadReadPtr(v, 8)) return NULL;
        return *(unsigned *)v == (unsigned)(g_base + 0xE39578) ? (int *)(v + 4) : NULL;
    }
    return NULL;
}
static unsigned g_ndp_tx, g_ndp_rx, g_ndp_add, g_ndp_del, g_ndp_bb;
static struct { unsigned long long id, mount; unsigned n, ids[NDP_MAX]; int bb[5]; DWORD sent; } g_ndp_h[128];
static struct { unsigned long long id, mount, mounted; unsigned n, ids[NDP_MAX], na, added[NDP_MAX], bbok; int bb[5], mtries, leaving; DWORD gone[NDP_MAX], since, mt, since_mg, lt; int ok; } g_ndp_j[128];
/* mounted guns: an NPC at a stationary gun is attached to it by FUN_100c76b0(CMountedWeapon comp (key FDE92C), pawn
 * comp) ("MountedWeapon - Attach": attaches the pawn entity to the gun, makes the gun its weapon, blackboard 9BB56DBB =
 * the gun's id); FUN_100c76c0 lets it go. The host's AI does it from a GO state (CE4580); a puppet only played the
 * gunner animation, ~0.5 m off the gun, and the gun did not turn. The host sends the gun's id (NDP1 mount) while its
 * NPC holds a weapons.MountedWeapons.* weapon; the joiner attaches its puppet the same way. */
#define MOUNT_BB_KEY 0x9BB56DBBu
static int ndp_mounted(unsigned long long id)
{
    int i;
    for (i = 0; i < 128; i++) if (g_ndp_j[i].id == id) return g_ndp_j[i].mounted != 0 || g_ndp_j[i].mount != ~0ULL;
    return 0;
}
static unsigned main_beaut_vt(BYTE *obj, BYTE **bcp)
{
    BYTE *bc = obj ? ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4)) : NULL;
    if (bcp) *bcp = bc;
    return bc && *(void **)(bc + 0x28) && !IsBadReadPtr(*(void **)(bc + 0x28), 4) ? **(unsigned **)(bc + 0x28) - (unsigned)g_base : 0;
}
/* while an NPC is at a gun, every 1.5 s on both copies: where it and the gun are, who the gun thinks uses it */
static void mount_diag(const char *tag, unsigned long long id, BYTE *obj, unsigned long long gun, DWORD now)
{
    static DWORD last[2];
    DWORD *l = &last[tag[0] == 'p'];
    void *hd = NULL, *mw;
    BYTE *go, *bc;
    unsigned vt;
    float *a, *b;
    if (now - *l < 1500) return;
    *l = now;
    go = entity_obj(gun, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!go) { logf_("mountd %s %llu: gun %llu not found", tag, id, gun); return; }
    mw = ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(go, (void *)(g_base + 0xFDE92C));
    vt = main_beaut_vt(obj, &bc);
    a = (float *)obj; b = (float *)go;
    {
        BYTE *pw = ((BYTE *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C)), *in = pw ? *(BYTE **)(pw + 0x10) + 0x140 : NULL;
        if (in && !IsBadReadPtr(in, 0x60)) {
            float *f = (float *)in;
            logf_("mountaim %s %llu: in2c (%.3f %.3f %.3f) in38 (%.3f %.3f %.3f) in44 (%.3f %.3f %.3f)", tag, id, f[11], f[12], f[13], f[14], f[15], f[16], f[17], f[18], f[19]);
        }
    }
    logf_("mountd %s %llu: pawn (%.2f %.2f %.2f) dir (%.2f %.2f) | gun %llu (%.2f %.2f %.2f) dir (%.2f %.2f) | main vt %x base vt %x | gun user %llx", tag, id,
          a[0x60 / 4], a[0x64 / 4], a[0x68 / 4], a[0x30 / 4], a[0x34 / 4], gun, b[0x60 / 4], b[0x64 / 4], b[0x68 / 4], b[0x30 / 4], b[0x34 / 4], vt,
          bc && *(void **)(bc + 0x2C) && !IsBadReadPtr(*(void **)(bc + 0x2C), 4) ? **(unsigned **)(bc + 0x2C) - (unsigned)g_base : 0,
          mw && *(BYTE **)((BYTE *)mw + 0x10) ? *(unsigned long long *)(*(BYTE **)((BYTE *)mw + 0x10) + 0x38) : 0ULL);
}
static int g_mountprof = 1;   /* mountprof 0|1: the puppet at a gun gets the mountedweapon beautifier profile */
static void mf_install(BYTE *bc);
static void mount_prof(BYTE *obj, int on);
static void mount_call(unsigned long long gun, BYTE *obj, int on)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    typedef void (__attribute__((thiscall)) *use_t)(void *mw, void *pawn);
    void *hd = NULL, *mw, *pc;
    BYTE *go = entity_obj(gun, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!go || !(mw = ((gcomp_t)(g_base + 0x4E2CC0))(go, (void *)(g_base + 0xFDE92C))) || !(pc = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C)))) {
        logf_("mount: gun %llu or pawn not found", gun); return;
    }
    ((use_t)(g_base + (on ? 0xC76B0 : 0xC76C0)))(mw, pc);
    mount_prof(obj, on);
}
/* the puppet's beautifiers for the gun (on) or for walking about */
static void mount_prof(BYTE *obj, int on)
{
    {
        /* the host's gunner is posed by the mountedweapon beautifier (profile CE7A971C); the puppet kept the
         * third-person one and stood ~0.5 m off the gun. Back to standard (10F7D787) when it lets go. */
        BYTE *bc;
        unsigned before = main_beaut_vt(obj, &bc), h = on ? 0xCE7A971Cu : 0x10F7D787u;
        int j;
        if (g_mountprof && bc) {
            ((void (__attribute__((thiscall)) *)(void *, unsigned *))(g_base + 0xE97C0))(bc, &h);
            mf_install(bc);
            for (j = 0; j < g_np_n; j++) if (g_np[j].obj == obj) g_np[j].mb = *(BYTE **)(bc + 0x28);
            if (!on && (!*(void **)(bc + 0x2C) || (**(unsigned **)(bc + 0x2C) != (unsigned)(g_base + 0xE16E98) && **(void ****)(bc + 0x2C) != g_nbt_vt))) {
                np_slot(obj, 0x2C, 0x608487bc, 0xFFFFFFFFu, 0xFFFFFFFFu);
            }
        }
        logf_("mount: puppet main beautifier vt %x -> %x, base vt %x (profile %08x%s)", before, main_beaut_vt(obj, NULL),
              bc && *(void **)(bc + 0x2C) ? **(unsigned **)(bc + 0x2C) - (unsigned)g_base : 0, h, g_mountprof ? "" : ", not set");
    }
}
static unsigned dep_movements(BYTE *obj, unsigned *ids)
{
    BYTE *k = dep_container(obj), **ch;
    unsigned i, n, m = 0;
    if (!k) return 0;
    n = *(unsigned *)(k + 0x2C); ch = *(BYTE ***)(k + 0x28);
    if (n > 64 || IsBadReadPtr(ch, n * 4)) return 0;
    for (i = 0; i < n && m < NDP_MAX; i++)
        if (ch[i] && !IsBadReadPtr(ch[i], 0x20) && !strcmp(res_type(ch[i]), "CMovementResource")) ids[m++] = *(unsigned *)(ch[i] + 0x1C);
    return m;
}
static void dep_host(unsigned long long id, BYTE *obj, int mounted, DWORD now)
{
    NpcDepPkt k;
    int i, fr = -1;
    memset(&k, 0, sizeof k);
    k.n = dep_movements(obj, k.ids);
    for (i = 0; i < 5; i++) { int *b = bb_int(obj, g_bb_ms_keys[i]); if (b) { k.bb[i] = *b; k.bbok |= 1u << i; } }
    k.mount = mounted ? pawn_bb_u64(id, MOUNT_BB_KEY) : ~0ULL;
    if (k.mount != ~0ULL) mount_diag("host", id, obj, k.mount, now);
    for (i = 0; i < 128; i++) { if (g_ndp_h[i].id == id) break; if (!g_ndp_h[i].id && fr < 0) fr = i; }
    if (i == 128) { if (fr < 0) return; i = fr; g_ndp_h[i].id = id; g_ndp_h[i].sent = 0; g_ndp_h[i].n = 0xFFFFFFFF; }
    if (g_ndp_h[i].n == k.n && !memcmp(g_ndp_h[i].ids, k.ids, k.n * 4) && !memcmp(g_ndp_h[i].bb, k.bb, sizeof k.bb) && g_ndp_h[i].mount == k.mount && now - g_ndp_h[i].sent < 3000) return;
    if (g_ndp_h[i].mount != k.mount && g_ndp_h[i].sent) logf_("ndp host %llu: mounted gun %llx -> %llx (main beautifier vt %x)", id, g_ndp_h[i].mount, k.mount, main_beaut_vt(obj, NULL));
    g_ndp_h[i].mount = k.mount;
    if (g_mslog && (g_ndp_h[i].n != k.n || memcmp(g_ndp_h[i].ids, k.ids, k.n * 4))) logf_("ndp host %llu: %u movements", id, k.n);
    g_ndp_h[i].n = k.n; memcpy(g_ndp_h[i].ids, k.ids, sizeof k.ids); memcpy(g_ndp_h[i].bb, k.bb, sizeof k.bb); g_ndp_h[i].sent = now;
    k.magic = NDP_MAGIC; k.id = id;
    sendto(g_ns, (char *)&k, sizeof k, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    g_ndp_tx++;
}
static void ndp_rx(const NpcDepPkt *k)
{
    int i, fr = -1;
    if (g_npc_role != 2 || k->n > NDP_MAX) return;
    g_ndp_rx++;
    for (i = 0; i < 128; i++) { if (g_ndp_j[i].id == k->id) break; if (!g_ndp_j[i].id && fr < 0) fr = i; }
    if (i == 128) { if (fr < 0) return; i = fr; memset(&g_ndp_j[i], 0, sizeof g_ndp_j[i]); g_ndp_j[i].id = k->id; }
    if (g_ndp_j[i].ok && (g_ndp_j[i].n != k->n || memcmp(g_ndp_j[i].ids, k->ids, k->n * 4))) g_ndp_j[i].since = 0;
    if (g_ndp_j[i].mount != k->mount) g_ndp_j[i].mtries = 0;
    g_ndp_j[i].n = k->n; memcpy(g_ndp_j[i].ids, k->ids, k->n * 4); memcpy(g_ndp_j[i].bb, k->bb, sizeof k->bb); g_ndp_j[i].bbok = k->bbok; g_ndp_j[i].mount = k->mount; g_ndp_j[i].ok = 1;
}
/* joiner, every pass for every puppet (not from the third-person beautifier's update: at a gun the main beautifier is
 * another class, dep_apply and the rest stop running there and the puppet never left the gun): the host NPC's gun,
 * attach (2 s apart, 3 tries per gun), let go when the host's lets go, then ask for the host's layers again */
/* Through the game's own states (mountstate 1): blackboard F6C2DF9D = the gun, force_use_mounted_weapon from xIdle ->
 * GetInMountedWeapon -> AttachToMounted (the engine attaches) -> UsingMountedWeapon, the only state that takes
 * startshooting at a gun. Attached directly (C76B0) a puppet stood at the gun in xIdle and never fired. The direct way stays
 * as the fallback; both at once leave the puppet without a weapon. */
#define MOUNT_TGT_KEY 0xF6C2DF9Du
#define SIG_USE_MG 0xE1029788u
#define SIG_LEAVE_MG 0xE8855A99u
static int g_mountstate = 1;
static void mount_tick(unsigned long long id, unsigned long long lid, BYTE *obj, DWORD now, int alive)
{
    int i, l;
    BYTE *st, *pw;
    for (i = 0; i < 128 && g_ndp_j[i].id != id; i++) ;
    if (i == 128 || !g_ndp_j[i].ok) return;
    if (g_ndp_j[i].mounted) mount_diag("puppet", id, obj, g_ndp_j[i].mounted, now);
    st = pawn_state_of(obj);
    pw = ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
    if (g_ndp_j[i].mounted && g_ndp_j[i].mounted != g_ndp_j[i].mount) {
        int off = pawn_bb_u64(lid, MOUNT_BB_KEY) != g_ndp_j[i].mounted;
        if (!off && alive && pw && g_mountstate) {
            if (!g_ndp_j[i].leaving) { g_ndp_j[i].leaving = 1; g_ndp_j[i].mt = now; }
            if (now - g_ndp_j[i].mt < 2500) {
                if (g_ndp_j[i].leaving == 2 && now - g_ndp_j[i].lt < 400) return;
                if (state_takes(st, SIG_LEAVE_MG)) {
                    if (state_takes(st, 0x45009466u)) pawn_state_event(pw, 0x45009466u);   /* still firing: stopshooting first */
                    pawn_state_event(pw, SIG_LEAVE_MG);
                    g_ndp_j[i].leaving = 2; g_ndp_j[i].lt = now;
                    return;
                }
                if (g_ndp_j[i].leaving == 2) return;   /* on its way out */
            }
        }
        logf_("mount: puppet %llu leaves gun %llu (%s)", id, g_ndp_j[i].mounted, off ? "by its states" : "directly");
        if (off) mount_prof(obj, 0); else mount_call(g_ndp_j[i].mounted, obj, 0);
        pawn_bb_set_u64(lid, MOUNT_TGT_KEY, ~0ULL);   /* or xIdle would use the gun again */
        g_ndp_j[i].mounted = 0; g_ndp_j[i].leaving = 0; g_ndp_j[i].mtries = 0;
        for (i = 0; i < 128; i++) if (g_nms_j[i].id == id) for (l = 0; l < 3; l++) g_nms_j[i].done[l] = 0x7FFFFFFF;
        return;
    }
    g_ndp_j[i].leaving = 0;
    if (g_ndp_j[i].mount == ~0ULL || g_ndp_j[i].mounted || !alive) return;
    if (pawn_bb_u64(lid, MOUNT_BB_KEY) == g_ndp_j[i].mount) {
        g_ndp_j[i].mounted = g_ndp_j[i].mount;
        logf_("mount: puppet %llu is at gun %llu after %lu ms, state vt %x", id, g_ndp_j[i].mount, (unsigned long)(now - g_ndp_j[i].mt), st ? *(unsigned *)st - (unsigned)g_base : 0);
        return;
    }
    if (g_ndp_j[i].mtries >= 5) return;
    if (g_mountstate && pw && g_ndp_j[i].mtries < 3) {
        if (g_ndp_j[i].mtries && now - g_ndp_j[i].mt < 4000) return;
        if (state_takes(st, SIG_USE_MG)) {
            g_ndp_j[i].mt = now; g_ndp_j[i].mtries++; g_ndp_j[i].since_mg = 0;
            pawn_bb_set_u64(lid, MOUNT_TGT_KEY, g_ndp_j[i].mount);
            pawn_state_event(pw, SIG_USE_MG);
            logf_("mount: puppet %llu told to use gun %llu (try %d)", id, g_ndp_j[i].mount, g_ndp_j[i].mtries);
            return;
        }
        /* resting or not activated yet: first back to xIdle. Firing its rifle: abort. stopshooting counts only at the end of
         * the shoot animation, which the host's gunner pose had replaced: the puppet stayed in FireBullets for good. Among
         * the shells: reload_abort */
        if (st && now - g_ndp_j[i].mt > 1000) {
            unsigned s = state_takes(st, 0xB66604ADu) ? 0xB66604ADu : *(unsigned *)st == (unsigned)(g_base + 0xF481A4) ? 0x0BF63BECu :
                         state_takes(st, 0xFAB5B424u) ? 0xFAB5B424u : state_takes(st, 0x78D1783Du) ? 0x78D1783Du : 0;
            static unsigned nl;
            g_ndp_j[i].mt = now;
            if (s) pawn_state_event(pw, s);
            if (nl++ < 60) {
                char sk[120] = "";
                int q, ns = *(int *)(st + 0x10);
                const BYTE *se = *(const BYTE **)(st + 0xC);
                if (ns > 0 && ns <= 200 && !IsBadReadPtr(se, ns * 0x24)) for (q = 0; q < ns && q < 10; q++) sprintf(sk + strlen(sk), " %08x", *(unsigned *)(se + q * 0x24 + 0x10));
                logf_("mount: puppet %llu cannot use the gun yet, state vt %x, signal %08x, takes%s", id, *(unsigned *)st - (unsigned)g_base, s, sk);
            }
        }
        if (!g_ndp_j[i].since_mg) g_ndp_j[i].since_mg = now;
        if (now - g_ndp_j[i].since_mg < 8000) return;
        g_ndp_j[i].mtries = 3; g_ndp_j[i].mt = now - 4001;
    }
    if (now - g_ndp_j[i].mt > (g_mountstate ? 4000u : 2000u)) {
        g_ndp_j[i].mt = now; g_ndp_j[i].mtries++; g_ndp_j[i].since_mg = 0;
        mount_call(g_ndp_j[i].mount, obj, 1);
        logf_("mount: puppet %llu takes gun %llu directly (try %d): blackboard now %llx", id, g_ndp_j[i].mount, g_ndp_j[i].mtries, pawn_bb_u64(lid, MOUNT_BB_KEY));
        if (pawn_bb_u64(lid, MOUNT_BB_KEY) == g_ndp_j[i].mount) g_ndp_j[i].mounted = g_ndp_j[i].mount;
    }
}
/* joiner: a gunner fires while the host's does. The gun loops by itself from startshooting to stopshooting; both only go to a
 * state that takes them (in xIdle stopshooting once knocked gunners off) */
static void mount_fire(int j, BYTE *obj, unsigned pulls, const float *shot, DWORD now)
{
    static unsigned seen[NPC_MAX], b0[NPC_MAX], h0[NPC_MAX];
    static DWORD pt[NPC_MAX], lt[NPC_MAX];
    static unsigned long long who[NPC_MAX];
    static unsigned bl[NPC_MAX], own[NPC_MAX];
    BYTE *st, *pw;
    float *ip = nbt_point(g_np[j].id, obj);
    if (ip && nbt_count(g_np[j].id) != bl[j]) {
        float ox = ip[0] - *(float *)(obj + 0x60), oy = ip[1] - *(float *)(obj + 0x64);
        bl[j] = nbt_count(g_np[j].id);
        if (ox * ox + oy * oy < 9.0f) own[j]++;
    }
    if (who[j] != g_np[j].id) { who[j] = g_np[j].id; seen[j] = h0[j] = pulls; b0[j] = bl[j] = nbt_count(g_np[j].id); pt[j] = 0; lt[j] = now; own[j] = 0; }
    if (pulls != seen[j]) { seen[j] = pulls; pt[j] = now; }
    st = pawn_state_of(obj);
    pw = ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
    if (!st || !pw) return;
    if (g_np[j].e.pad & 2) {
        static float gp[NPC_MAX], gy[NPC_MAX];
        static DWORD gt[NPC_MAX];
        float wp = g_np[j].e.aim[1] * 0.001f, wy = g_np[j].e.aim[3] * 0.001f, k = now - gt[j] > 500 ? 1.0f : (now - gt[j]) * 0.012f;
        BYTE *m = g_np[j].mem, *pd = *(BYTE **)(pw + 0x10);
        if (k > 1.0f) k = 1.0f;
        gt[j] = now;
        gp[j] += (wp - gp[j]) * k; gy[j] = remainderf(gy[j] + remainderf(wy - gy[j], 6.2831853f) * k, 6.2831853f);   /* 5 packets a second */
        if (m) { np_q(m + 0xAC, gp[j], 360.0f); np_q(m + 0xC0, gy[j], 360.0f); np_q(m + 0xD4, gp[j], 360.0f); np_q(m + 0xE8, gy[j], 360.0f); }
        if (pd) { *(float *)(pd + 0x178) = gp[j]; *(float *)(pd + 0x17C) = 0; *(float *)(pd + 0x180) = gy[j]; }
    }
    if (pt[j] && now - pt[j] < 260 && g_np[j].mem && state_takes(st, SIG_LEAVE_MG)) {   /* at the gun: its own rifle got the gun's shots and never left the fire state */
        /* where the bullets land: without this block (NetPlayer hands it to the weapon, FUN_1012f130) the fire state loops
         * and no bullet is made */
        float mo[3], ml;
        BYTE *m = g_np[j].mem;
        float tp[3];
        int q;
        float sx = shot[0] - *(float *)(obj + 0x60), sy = shot[1] - *(float *)(obj + 0x64);
        if ((shot[0] != 0 || shot[1] != 0) && sx * sx + sy * sy > 3.0f * 3.0f) memcpy(tp, shot, sizeof tp);
        else {
            float y = g_np[j].e.aim[3] * 0.001f;
            tp[0] = *(float *)(obj + 0x60) - 40.0f * sinf(y); tp[1] = *(float *)(obj + 0x64) + 40.0f * cosf(y); tp[2] = *(float *)(obj + 0x68) + 1.35f;
        }
        /* the muzzle, 2 m ahead of the pawn: from its chest the bullets hit the gun 1 m in front of it (622 of 633) */
        mo[0] = tp[0] - *(float *)(obj + 0x60); mo[1] = tp[1] - *(float *)(obj + 0x64); mo[2] = tp[2] - *(float *)(obj + 0x68) - 1.35f;
        ml = sqrtf(mo[0] * mo[0] + mo[1] * mo[1] + mo[2] * mo[2]);
        for (q = 0; q < 3; q++) mo[q] *= ml > 0.1f ? (ml > 4.0f ? 2.0f : ml * 0.5f) / ml : 0;
        mo[2] += 1.35f;
        *(int *)(m + 0x1A0) = -1; m[0x19C] = 1;
        *(unsigned *)(m + 0x218) = 0xFFFFFFFFu; *(unsigned *)(m + 0x21C) = 0xFFFFFFFFu; m[0x214] = 1;
        np_pos(m + 0x1A4, tp);
        for (q = 0; q < 3; q++) np_q(m + 0x220 + 0x14 * q, mo[q], 3.0f);
    }
    /* not ahead of the host: the gun loops faster than the packets can stop it */
    if (pt[j] && now - pt[j] < 260 && (int)(nbt_count(g_np[j].id) - b0[j]) < (int)(pulls - h0[j]) + 1) { if (state_takes(st, SIG_LEAVE_MG) && state_takes(st, 0x121ADE93u)) pawn_state_event(pw, 0x121ADE93u); }
    else if (state_takes(st, SIG_LEAVE_MG) && state_takes(st, 0x45009466u)) pawn_state_event(pw, 0x45009466u);
    if (now - lt[j] > 5000) {
        unsigned bn = nbt_count(g_np[j].id);
        if (pulls != h0[j] || bn != b0[j])
            logf_("gunner %llu: host %u bullets, ours %u in %lu ms; state vt %x, weapon '%s', %u within 3 m, impact (%.1f %.1f %.1f), host's (%.1f %.1f %.1f)", g_np[j].id, pulls - h0[j], bn - b0[j], (unsigned long)(now - lt[j]),
                  *(unsigned *)st - (unsigned)g_base, g_np[j].wname, own[j], ip ? ip[0] : 0, ip ? ip[1] : 0, ip ? ip[2] : 0, shot[0], shot[1], shot[2]);
        h0[j] = pulls; b0[j] = bn; lt[j] = now; own[j] = 0;
    }
}
/* joiner: make the puppet's container hold the host's movements; 1 = all of them loaded (or no list / given up) */
static int dep_apply(unsigned long long id, BYTE *obj, DWORD now)
{
    typedef BYTE *(__attribute__((thiscall)) *find_t)(void *c, unsigned *id);
    typedef void (__attribute__((thiscall)) *rem_t)(void *c, void *r);
    typedef char (__attribute__((thiscall)) *lf_t)(void *);
    BYTE *k = dep_container(obj), *r;
    unsigned j, a, in;
    int i, ready = 1;
    for (i = 0; i < 128 && g_ndp_j[i].id != id; i++) ;
    if (i == 128 || !g_ndp_j[i].ok || !k) return 1;
    for (j = 0; j < 5; j++) {
        int *b;
        if (!(g_ndp_j[i].bbok >> j & 1) || !(b = bb_int(obj, g_bb_ms_keys[j])) || *b == g_ndp_j[i].bb[j]) continue;
        if (++g_ndp_bb <= 300 || g_mslog) logf_("ndp: puppet %llu blackboard %08x: %x -> host's %x", id, g_bb_ms_keys[j], *b, g_ndp_j[i].bb[j]);
        *b = g_ndp_j[i].bb[j];
    }
    for (j = 0; j < g_ndp_j[i].n; j++) {
        unsigned rid = g_ndp_j[i].ids[j];
        if (!(r = ((find_t)(*(void ***)k)[0x48 / 4])(k, &rid))) {
            ((void (*)(unsigned *, void *))(g_base + 0x520A60))(&rid, k);
            if (!(r = ((find_t)(*(void ***)k)[0x48 / 4])(k, &rid))) { ready = 0; continue; }
            if (++g_ndp_add <= 200 || g_mslog) logf_("ndp: puppet %llu + movement %08x", id, rid);
            for (a = 0; a < g_ndp_j[i].na && g_ndp_j[i].added[a] != rid; a++) ;
            if (a == g_ndp_j[i].na && a < NDP_MAX) { g_ndp_j[i].added[a] = rid; g_ndp_j[i].gone[a] = 0; g_ndp_j[i].na++; }
        }
        if (!((lf_t)(*(void ***)r)[6])(r)) ready = 0;
    }
    /* the ones we added that the host no longer has: removed 10 s after it dropped them */
    for (a = 0; a < g_ndp_j[i].na; a++) {
        for (in = 0, j = 0; j < g_ndp_j[i].n; j++) if (g_ndp_j[i].ids[j] == g_ndp_j[i].added[a]) in = 1;
        if (in) { g_ndp_j[i].gone[a] = 0; continue; }
        if (!g_ndp_j[i].gone[a]) { g_ndp_j[i].gone[a] = now | 1; continue; }
        if (now - g_ndp_j[i].gone[a] < 10000) continue;
        if ((r = ((find_t)(*(void ***)k)[0x48 / 4])(k, &g_ndp_j[i].added[a]))) {
            BYTE **ch = *(BYTE ***)(k + 0x28);
            unsigned n = *(unsigned *)(k + 0x2C), c;
            for (c = 0; c < n && ch[c] != r; c++) ;
            if (c < n) { ((rem_t)(*(void ***)k)[0x64 / 4])(k, r); if (++g_ndp_del <= 200 || g_mslog) logf_("ndp: puppet %llu - movement %08x", id, g_ndp_j[i].added[a]); }
        }
        g_ndp_j[i].na--;
        g_ndp_j[i].added[a] = g_ndp_j[i].added[g_ndp_j[i].na]; g_ndp_j[i].gone[a] = g_ndp_j[i].gone[g_ndp_j[i].na]; a--;
    }
    if (ready) { g_ndp_j[i].since = 0; return 1; }
    if (!g_ndp_j[i].since) g_ndp_j[i].since = now | 1;
    return now - g_ndp_j[i].since > 5000;   /* still not loaded after 5 s: request anyway (the guard drops it) */
}
/* joiner, after the puppet's beautifier update: request the host's ids on layers that differ */
static void nms_apply(unsigned long long id, BYTE *obj, const unsigned *v)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    typedef void (__attribute__((thiscall)) *req_t)(void *ac, int ms, int layer, int flag, float blend);
    const int *cur = (const int *)((const BYTE *)v - 0x10 + 0x220);
    BYTE *ac;
    int i, l;
    if (!g_nmssync) return;
    { static LONG last; static DWORD t; DWORD now = GetTickCount();
      if (g_ms_skips != last && now - t > 5000) { logf_("ms guard: %ld requests skipped (no clip loaded)", g_ms_skips); last = g_ms_skips; t = now; } }
    for (i = 0; i < 128 && g_nms_j[i].id != id; i++) ;
    if (i == 128 || !g_nms_j[i].ok) return;
    if (!(ac = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDF190)))) return;
    if (!dep_apply(id, obj, GetTickCount())) return;
    /* layer 2 holds the props' gestures (beer, cigarette: 58x); before NDP1 a puppet asked for one crashed in the
     * layer update right after (Dunia+286F82), like the relayed layered STP before: nmslayers 2 leaves it out */
    for (l = 0; l < g_nmslayers; l++)
        /* once per host change: asked again every frame, a layer the puppet resets itself (layer 2 went back to -1
         * each frame) left its node pointer bad (Dunia+CF7D63, read of 2) */
        if (cur[l] != g_nms_j[i].ms[l] && (g_nms_j[i].done[l] != g_nms_j[i].ms[l] ||
            (g_nms_j[i].tries[l] < 3 && GetTickCount() - g_nms_j[i].at[l] > 1000))) {
            g_nms_j[i].tries[l] = g_nms_j[i].done[l] != g_nms_j[i].ms[l] ? 0 : g_nms_j[i].tries[l] + 1;
            g_nms_j[i].done[l] = g_nms_j[i].ms[l]; g_nms_j[i].at[l] = GetTickCount();
            if (++g_nms_set <= 300 || g_mslog) logf_("nms: puppet %llu layer %d: %x -> host's %x", id, l, cur[l], g_nms_j[i].ms[l]);
            ((req_t)(g_base + 0x51F500))(ac, g_nms_j[i].ms[l], l, 0, 0.0f);
        }
}
/* why a puppet's layer 0 has no move state (npcfire stats): host's id, requested, tries, resources */
static void nms_diag(unsigned long long id, BYTE *obj, char *out, int n)
{
    const unsigned *v = obj ? npc_animvars(obj) : NULL;
    int i, d;
    for (i = 0; i < 128 && g_nms_j[i].id != id; i++) ;
    for (d = 0; d < 128 && g_ndp_j[d].id != id; d++) ;
    snprintf(out, n, "layer0 now %x, host %x (entry %s, ok %d, done %x, tries %d), ndp %s (host ids %u, added %u, ok %d)",
             v ? *(const int *)((const BYTE *)v - 0x10 + 0x220) : -2, i < 128 ? g_nms_j[i].ms[0] : -2, i < 128 ? "yes" : "no", i < 128 ? g_nms_j[i].ok : -1,
             i < 128 ? g_nms_j[i].done[0] : -2, i < 128 ? g_nms_j[i].tries[0] : -1, d < 128 ? "yes" : "no", d < 128 ? g_ndp_j[d].n : 0, d < 128 ? g_ndp_j[d].na : 0, d < 128 ? g_ndp_j[d].ok : -1);
}
/* a layer whose move state has no animation loaded here (the host's AI streamed it in for the NPC, the puppet's did
 * not): FUN_10284770 asks both of its blend nodes for it (vf+0x80) and passed null on to FUN_10282d10 (Dunia+282D52,
 * read of 0). Patched at 102848F0: when the second one is null too, it leaves the way it does when vf+0x64 fails
 * (10284BC1), so the layer just does not play that request. */
static void ms_guard_install(void)
{
    static const BYTE orig[10] = { 0x8B, 0x82, 0x88, 0x00, 0x00, 0x00, 0xFF, 0xD0, 0xEB, 0x07 };
    BYTE *at = g_base + 0x2848F0, *c;
    DWORD old;
    if (memcmp(at, orig, sizeof orig)) { logf_("ms guard: unexpected bytes at 2848F0"); return; }
    c = (BYTE *)VirtualAlloc(NULL, 64, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    memcpy(c, orig, 8);                                           /* mov eax,[edx+88h]; call eax (st0 = float) */
    memcpy(c + 8, "\x83\xBC\x24\x94\x00\x00\x00\x00", 8);          /* cmp dword [esp+94h],0 */
    c[16] = 0x74; c[17] = 5;                                      /* je +5 */
    c[18] = 0xE9; *(DWORD *)(c + 19) = (DWORD)(g_base + 0x284901) - (DWORD)(c + 23);
    c[23] = 0xFF; c[24] = 0x05; *(DWORD *)(c + 25) = (DWORD)&g_ms_skips;   /* inc dword [g_ms_skips] */
    c[29] = 0xDD; c[30] = 0xD8;                                   /* fstp st(0) */
    c[31] = 0xE9; *(DWORD *)(c + 32) = (DWORD)(g_base + 0x284BC1) - (DWORD)(c + 36);
    VirtualProtect(at, 10, PAGE_EXECUTE_READWRITE, &old);
    at[0] = 0xE9; *(DWORD *)(at + 1) = (DWORD)c - (DWORD)(at + 5);
    memset(at + 5, 0x90, 5);
    VirtualProtect(at, 10, old, &old);
    FlushInstructionCache(GetCurrentProcess(), at, 10);
    logf_("ms guard: missing layer animation no longer crashes (2848F0)");
}
static unsigned *npc_animvars(BYTE *obj)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    BYTE *ac = obj ? ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDF190)) : NULL, *vb;
    if (!ac || IsBadReadPtr(ac + 0x1C, 4) || !(vb = *(BYTE **)(ac + 0x1C)) || IsBadWritePtr(vb + 0x10, NANM_VARS * 4)) return NULL;
    return (unsigned *)(vb + 0x10);
}
/* npcweap: log what an NPC holds whenever it changes (inventory FUN_1007e140(pawn), mode FUN_10125f40, current
 * FUN_10127da0, name by GetEntityName): do idle actions (flask, food) switch to inventory items? */
#define NWPN_MAGIC 0x4E50574Eu
#pragma pack(push, 1)
typedef struct { unsigned magic; unsigned long long id; unsigned cat; char name[64]; } NpcWeapPkt;
#pragma pack(pop)
static int npc_weap_watch(const char *who, unsigned long long id, BYTE *obj, void **wcur, int *wmode, char *wname, unsigned *wcat)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    typedef void *(__fastcall *inv_t)(void *pawn);
    typedef int (__attribute__((thiscall)) *iget_t)(void *inv);
    typedef void *(__attribute__((thiscall)) *cur_t)(void *inv);
    void *pawn = obj ? ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C)) : NULL, *inv, *cur = NULL;
    int mode = -1;
    char code[96], name[96] = "";
    if (!pawn || !(inv = ((inv_t)(g_base + 0x7E140))(pawn))) return 0;
    mode = ((iget_t)(g_base + 0x125F40))(inv);
    cur = mode == 1 ? ((cur_t)(g_base + 0x127DA0))(inv) : NULL;
    if (cur == *wcur && mode == *wmode) return 0;
    *wcur = cur; *wmode = mode; *wcat = 0;
    if (cur) {
        typedef unsigned (__attribute__((thiscall)) *slot_t)(void *weapon);
        void *wh = *(void **)((BYTE *)cur + 8);
        unsigned slot = ((slot_t)(*(void ***)cur)[0x8C / 4])(cur);
        if (slot && !IsBadReadPtr((void *)slot, 4)) *wcat = *(unsigned *)slot;
        if (wh && !IsBadReadPtr(wh, 8)) { snprintf(code, sizeof code, "__out = tostring(GetEntityName('%llu'))", *(unsigned long long *)wh); lua_eval(code, name, sizeof name); }
        if (!strcmp(name, "nil")) name[0] = 0;
    }
    memcpy(wname, name, 64); wname[63] = 0;
    logf_("npcweap %s %llu: mode %d, current %p '%s' category %08x", who, id, mode, cur, wname, *wcat);
    return 1;
}
static void npc_host_tick(DWORD now)
{
    static DWORD last_scan, last_send;
    static unsigned seq;
    NpcPkt pk;
    int i, n = 0;
    static IncScan hs;
    static float mp[4];
    if (g_agentcmp) {
        IncScan t; int a = 0, b = 0, r;
        g_agentcmp = 0;
        memset(&t, 0, sizeof t);
        g_agentlist = 0; while (!npc_scan_step(&t, 64u << 20, agent_count_cb, &b)) ; g_agentlist = 1;
        r = agent_list_walk(agent_count_cb, &a);
        logf_("agentlist: the game's list %d agents (walk %d), memory scan %d", a, r, b);
    }
    if (g_npc_role != 1 || g_ns == INVALID_SOCKET || !player_ready(g_net_id)) return;
    /* re-pick the NPCs near us or the avatar: a pass every 15 s, 16 MB of memory per frame (a full pass at once was a
     * ~280 ms hitch); the finished list keeps the mementos and counters of the NPCs that stay. The game's own agent list
     * is cheap to walk, so with it a pass runs every second: reinforcements showed up on the joiner up to 15 s late,
     * 8 m away in plain sight (2027-01-01) */
    if (!hs.busy && (!last_scan || now - last_scan > (g_agentlist ? 1000u : 15000u))) {
        void *hd = NULL;
        BYTE *me = entity_obj(g_net_id, &hd), *av;
        if (hd) { (*(int *)((BYTE *)hd + 8))--; hd = NULL; }
        memset(mp, 0, sizeof mp);
        if (me) memcpy(mp, me + 0x60, 2 * sizeof(float));
        av = g_av_id ? entity_obj(g_av_id, &hd) : NULL;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (av) memcpy(mp + 2, av + 0x60, 2 * sizeof(float)); else { mp[2] = mp[0]; mp[3] = mp[1]; }
        g_nb_n = 0; last_scan = now; hs.busy = 0;
        npc_scan_step(&hs, 0, npc_host_cb, mp);
    }
    if (hs.busy && npc_scan_step(&hs, 16u << 20, npc_host_cb, mp)) {
        int j, changed = g_nb_n != g_nh_n;
        for (i = 0; i < g_nb_n; i++) {
            for (j = 0; j < g_nh_n && g_nh[j].id != g_nb[i].id; j++) ;
            if (j < g_nh_n) { g_nb[i].mem = g_nh[j].mem; g_nb[i].shots = g_nh[j].shots; g_nb[i].bseen = g_nh[j].bseen; g_nb[i].pseen = g_nh[j].pseen; g_nb[i].fired = g_nh[j].fired; g_nb[i].fires = g_nh[j].fires; g_nb[i].lastfire = g_nh[j].lastfire; g_nb[i].wcur = g_nh[j].wcur; g_nb[i].wmode = g_nh[j].wmode; memcpy(g_nb[i].wname, g_nh[j].wname, 64); g_nb[i].wcat = g_nh[j].wcat; g_nb[i].lastact = g_nh[j].lastact; }
            else changed = 1;
        }
        memcpy(g_nh, g_nb, sizeof g_nh); g_nh_n = g_nb_n;
        if (changed) logf_("npcsync host: %d NPCs within %.0f m of us or the avatar (pass %lu ms)", g_nh_n, g_npc_rad, GetTickCount() - last_scan);
    }
    /* 5 states a second (was 10): with the animation and weapon messages the host sent ~75 datagrams a second, and the
     * Steam link broke after 15-20 s twice; NetPlayer smooths between states */
    if (now - last_send < 200) return;
    last_send = now;
    memset(&pk, 0, sizeof pk);
    for (i = 0; i < g_nh_n; i++) {
        typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
        void *hd = NULL, *pawn;
        BYTE *obj = entity_obj(g_nh[i].id, &hd), *m;
        NpcEnt *e = &pk.e[n];
        int k;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (!obj) { g_nh[i].obj = NULL; continue; }   /* gone from the world: never use the old pointer again */
        pawn = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
        if (!pawn) continue;
        if (!g_nh[i].mem) g_nh[i].mem = ((np_factory_t)(g_base + 0x40110))();
        g_nh[i].obj = obj;
        if (g_hitsync) st_hook_npc(obj);
        /* the NPC's weapon (or none, holstered) goes to the joiner on every change and every 4 s */
        if (npc_weap_watch("host", g_nh[i].id, obj, &g_nh[i].wcur, &g_nh[i].wmode, g_nh[i].wname, &g_nh[i].wcat) || now - g_nh[i].wsent > 4000) {
            NpcWeapPkt w;
            memset(&w, 0, sizeof w);
            w.magic = NWPN_MAGIC; w.id = g_nh[i].id; w.cat = g_nh[i].wcat; memcpy(w.name, g_nh[i].wname, sizeof w.name);
            sendto(g_ns, (char *)&w, sizeof w, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
            g_nh[i].wsent = now;
        }
        if (!(m = g_nh[i].mem)) continue;
        *(void **)(g_npc_this + 0x10) = pawn;
        if (!enc_safe(g_npc_this, m, g_nh[i].id)) continue;
        e->id = g_nh[i].id;
        memcpy(e->pos, obj + 0x60, sizeof e->pos);
        for (k = 0; k < 3; k++) e->vel[k] = *(int *)(m + 0x78 + 0x14 * k);
        e->aim[0] = *(int *)(m + 0xB4); e->aim[1] = *(int *)(m + 0xC8); e->aim[2] = *(int *)(m + 0xDC); e->aim[3] = *(int *)(m + 0xF0);
        /* the encoder leaves the first (look) pair at 0/0 for AI pawns while the second pair holds the body yaw (a doorman
         * facing 1.67 rad stood at 0 on the joiner, the third-person beautifier turns the body to the look pair): the body
         * yaw goes into both; head turns come with the animation graph inputs */
        e->aim[1] = e->aim[3];
        { float *sp = nbt_point(e->id, obj); if (sp) memcpy(e->shot, sp, 12); else memset(e->shot, 0, 12); }
        /* aim[0] (always 0 on the puppet) carries the entity's real yaw in milliradians: the encoded yaw is where the
         * NPC looks, walking that is not where its body points (puppets walked up to 100 degrees off) */
        e->aim[0] = (int)(atan2f(*(float *)(obj + 0x34), *(float *)(obj + 0x30)) * 1000.0f);
        e->s104 = m[0x104]; e->s11c = m[0x11C]; e->s110 = m[0x110];
        { BYTE *pd = *(BYTE **)((BYTE *)pawn + 0x10); e->pad = pd ? pd[0x2D0 + 4] & 1 : 0;
          /* at a mounted gun (pad bit 1): the gun's own aim, pawn input +0x38 (pitch) / +0x40 (yaw), in milliradians. The
           * encoded angles pointed the puppet's gun backwards */
          if (pd && main_beaut_vt(obj, NULL) == 0xE16CD8) {
              e->pad |= 2;
              e->aim[1] = (int)(remainderf(*(float *)(pd + 0x178), 6.2831853f) * 1000.0f); e->aim[3] = (int)(remainderf(*(float *)(pd + 0x180), 6.2831853f) * 1000.0f);
          } }
        if (e->s104 && !g_nh[i].lastfire) g_nh[i].fires++;
        g_nh[i].lastfire = e->s104;
        e->hp = npc_hp(obj, &e->hpmax);
        {
            /* the agent's combat state: the joiner writes it into its paused puppet, so its own town-alarm check
             * (FUN_1095d5a0: an agent in state 2..5) rises in the same packet as the host's */
            BYTE *acp = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFE4090)), *aag = acp ? *(BYTE **)(acp + 0x14) : NULL;
            e->ast = aag && !IsBadReadPtr(aag + 0x274, 8) ? (unsigned char)*(int *)(aag + 0x274) : 0xFF;
            e->ast2 = aag && !IsBadReadPtr(aag + 0x274, 8) ? (unsigned char)*(int *)(aag + 0x278) : 0xFF;
            /* and its zone (kind +0x998, flags +0x99C): a paused puppet never recomputes them, so the joiner's alarm
             * recount did not count it (alarm set from the host was dropped again within a frame) */
            e->zk = aag && !IsBadReadPtr(aag + 0x998, 8) ? (unsigned char)*(int *)(aag + 0x998) : 0xFF;
            e->zf = aag && !IsBadReadPtr(aag + 0x998, 8) ? aag[0x99C] : 0xFF;
        }
        {
            /* an automatic weapon fires on while the trigger is held: one pull, ten bullets. Only the pulls were sent, so a
             * burst was one or two shots on the joiner (owner: "A sees it shoot, B sees no shots"). The larger of the two
             * advances the count: a pull without a bullet event still shows */
            unsigned b = nbt_count(e->id), db = b - g_nh[i].bseen, dp = g_nh[i].shots - g_nh[i].pseen;
            g_nh[i].bseen = b; g_nh[i].pseen = g_nh[i].shots;
            g_nh[i].fired += g_npcbullets && db > dp ? db : dp;
            {
                static unsigned tb, tp; static DWORD tl;
                tb += db; tp += dp;
                if (now - tl > 10000) { if (tb || tp) logf_("npcfire host: %u bullets, %u trigger pulls in %u ms", tb, tp, now - tl); tl = now; tb = tp = 0; }
            }
            e->pulls = g_nh[i].fired;
        }
        n++;
    }
    if (g_npcanim)
        for (i = 0; i < g_nh_n; i++) {
            NpcAnimPkt a;
            /* the entity is looked up again: a cached pointer of an NPC that had left the world crashed the host in
             * GetComponent (Dunia+0x4ddb8a, read of ffffffff) */
            void *hd2 = NULL;
            BYTE *o2 = entity_obj(g_nh[i].id, &hd2);
            unsigned *v;
            if (hd2) (*(int *)((BYTE *)hd2 + 8))--;
            v = o2 ? npc_animvars(o2) : NULL;
            if (!v || !safe_read(v, a.v, sizeof a.v)) continue;
            ms_watch("host", g_nh[i].id, v);
            nms_host(g_nh[i].id, v, now);
            if (g_nmssync) dep_host(g_nh[i].id, o2, !strncmp(g_nh[i].wname, "weapons.MountedWeapons.", 23), now);
            if (a.v[0x58] != g_nh[i].lastact) {
                logf_("npcact host %llu: action v58 %d -> %d (v42 %u v48 %u v11 %u v12 %u)", g_nh[i].id, (int)g_nh[i].lastact, (int)a.v[0x58], a.v[0x42],
                      a.v[0x48], a.v[0x11], a.v[0x12]);
                g_nh[i].lastact = a.v[0x58];
            }
            /* right away when the action state changes (v58 action, v42 running, v11/v12/v48 calm or alert), otherwise
             * every 2 s. "Only on change" was not enough: during an action the progress variables change every frame,
             * and these datagrams were ~43 of the host's ~67 a second through the relay */
            {
                unsigned key = (a.v[0x58] * 31u + a.v[0x42]) * 31u + ((a.v[0x11] * 31u + a.v[0x12]) * 31u + a.v[0x48]);
                if (key == g_nh[i].animhash && now - g_nh[i].animsent < (g_npcanim == 2 ? 200u : 2000u)) continue;
                g_nh[i].animhash = key; g_nh[i].animsent = now;
            }
            a.magic = NANM_MAGIC; a.id = g_nh[i].id;
            sendto(g_ns, (char *)&a, sizeof a, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
        }
    pk.magic = NPC_MAGIC; pk.seq = ++seq; pk.count = n;
    /* at most 12 NPCs per datagram (~800 bytes): 24 made ~1.5 KB, over one network packet; over the Steam relay both
     * sides then saw the other leave the lobby 16 s into the session */
    for (i = 0; i < n; i += 12) {
        NpcPkt part;
        int c = n - i < 12 ? n - i : 12;
        part.magic = NPC_MAGIC; part.seq = pk.seq; part.count = c; part.total = (unsigned)n | (g_alm_host ? 0x80000000u : 0); part.zone = g_alm_zone;
        memcpy(part.e, pk.e + i, c * sizeof(NpcEnt));
        sendto(g_ns, (char *)&part, 24 + c * sizeof(NpcEnt), 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    }
}
static unsigned g_np_hostcount;
static DWORD g_np_first;
/* A puppet's position used to come from NetPlayer physics corrected by 5 states a second: its controller climbed
 * things the host's NPC walks around (running puppets up to 1.45 m in the air), and errors over 1.5 m snapped back and
 * forth (owner: "teleports, flies"). Instead the last host positions are kept with their arrival time and the puppet
 * is placed every frame on that path, npcinterp ms in the past so there are two states to blend between. */
static DWORD g_np_lastrx;
static DWORD g_np_firet[NPC_MAX];       /* last replayed shot of a puppet */
/* joiner: how long our player has been in the world; a save NPC missing in the first 20 s after a load is usually still
 * streaming in (a copy spawned then made a twin, and removing the original when it came crashed once: R6025) */
static DWORD join_ready_ms(DWORD now)
{
    static DWORD since;
    if (!player_ready(g_net_id)) { since = 0; return 0; }
    if (!since) since = now | 1;
    return (int)(now - since) > 0 ? now - since : 0;
}static DWORD g_np_miss[NPC_MAX];        /* when a save NPC near us was first found missing here */
static unsigned char g_np_rm[NPC_MAX];   /* puppet removed because the host no longer has it: spawn again if it returns */
typedef struct { DWORD t; float p[3], y; } NpSample;
static NpSample g_np_s[NPC_MAX][8];
static float g_np_step[NPC_MAX], g_np_drift[NPC_MAX];   /* npcdiff: fastest placement step (m/s), largest move between our placements */
/* bullets this puppet really fired since the last call */
static unsigned npf_bul(int q)
{
    static unsigned last[NPC_MAX];
    unsigned n = nbt_count(g_np[q].id), d = n - last[q];
    last[q] = n;
    return d;
}

static unsigned g_np_sn[NPC_MAX];
/* out: x y z yaw. No extrapolation: running ahead of a late state and being pulled back was a short teleport */
static float npc_yaw_lerp(float a, float b, float f)
{
    float d = b - a;
    while (d > 3.14159265f) d -= 6.2831853f;
    while (d < -3.14159265f) d += 6.2831853f;
    return a + d * f;
}
static int npc_interp(int j, DWORD now, float *out)
{
    unsigned n = g_np_sn[j], c = n > 8 ? 8 : n, k;
    DWORD r = now - (DWORD)g_npcinterp;
    const NpSample *b, *a;
    float f;
    int i;
    if (!c) return 0;
    b = &g_np_s[j][(n - 1) & 7];
    if ((int)(r - b->t) >= 0) { memcpy(out, b->p, 3 * sizeof(float)); out[3] = b->y; return 1; }
    for (k = 1; k < c; k++) {
        a = &g_np_s[j][(n - 1 - k) & 7];
        if ((int)(r - a->t) >= 0) {
            f = b->t != a->t ? (float)(r - a->t) / (float)(b->t - a->t) : 1;
            for (i = 0; i < 3; i++) out[i] = a->p[i] + (b->p[i] - a->p[i]) * f;
            out[3] = npc_yaw_lerp(a->y, b->y, f);
            return 1;
        }
        b = a;
    }
    memcpy(out, b->p, 3 * sizeof(float)); out[3] = b->y;
    return 1;
}
static void npc_rx(const NpcPkt *pk, int len)
{
    unsigned i;
    int j;
    if (g_npc_role != 2 || len < 24 || pk->count > NPC_MAX || len < (int)(24 + pk->count * sizeof(NpcEnt))) return;
    g_np_hostcount = pk->total & 0x7FFFFFFFu;   /* was the datagram's count (12 at most), so "the host's list is full" never held */
    g_alm_host = pk->total >> 31;   /* the host's town alarm (almsync) */
    g_alm_zone_rx = pk->zone;
    if (g_almsync && g_alm_host) alm_set(pk->zone);   /* at once: the game recounts its own alarm only every few seconds */
    if (!g_np_first) g_np_first = GetTickCount() | 1;
    for (i = 0; i < pk->count; i++) {
        for (j = 0; j < g_np_n && g_np[j].id != pk->e[i].id; j++) ;
        if (j == g_np_n && g_np_n >= NPC_MAX) {
            /* full: reuse the slot of an NPC the host has not sent for 30 s and that is no live puppet here (slots were never freed) */
            DWORD nowr = GetTickCount();
            int k, best = -1;
            for (k = 0; k < g_np_n; k++) if ((int)(nowr - g_np[k].last) > 30000 && (g_np[k].state != 1 || g_np[k].gone) && (best < 0 || g_np[k].last < g_np[best].last)) best = k;
            if (best < 0) continue;
            logf_("npcsync join: slot %d of NPC %llu reused for %llu (not sent for %lu s)", best, g_np[best].id, pk->e[i].id, (unsigned long)((nowr - g_np[best].last) / 1000));
            j = best; g_np_sn[j] = 0; g_np_miss[j] = 0; g_np_rm[j] = 0; g_np_firet[j] = 0;
            memset(&g_np[j], 0, sizeof g_np[j]); g_np[j].id = pk->e[i].id;
        } else if (j == g_np_n) { memset(&g_np[j], 0, sizeof g_np[j]); g_np[j].id = pk->e[i].id; g_np_n++; }
        g_np[j].e = pk->e[i]; g_np[j].last = GetTickCount();
        if (g_np_sn[j]) {
            /* spin research: how fast the yaw the host sends changes */
            const NpSample *ps = &g_np_s[j][(g_np_sn[j] - 1) & 7];
            float dy = pk->e[i].aim[0] * 0.001f - ps->y;
            static unsigned spun;
            while (dy > 3.14159265f) dy -= 6.2831853f;
            while (dy < -3.14159265f) dy += 6.2831853f;
            { static int pa3[NPC_MAX]; if (fabsf(dy) > 0.5f && spun++ < 3000) logf_("npcspin %llu: host yaw %+.0f deg in %lu ms (now %.0f), look raw %d (was %d), vel %d %d, flag %d", g_np[j].id, dy * 57.3f, (unsigned long)(g_np[j].last - ps->t), pk->e[i].aim[0] * 0.0573f, pk->e[i].aim[3], pa3[j], pk->e[i].vel[0], pk->e[i].vel[1], pk->e[i].pad & 1); pa3[j] = pk->e[i].aim[3]; }
        }
        { NpSample *s = &g_np_s[j][g_np_sn[j]++ & 7]; s->t = g_np[j].last; memcpy(s->p, pk->e[i].pos, sizeof s->p); s->y = pk->e[i].aim[0] * 0.001f; }
        g_np_lastrx = g_np[j].last;
    }
}
static unsigned long long npc_id_of(BYTE *obj)
{
    int i;
    for (i = 0; i < g_np_n; i++) if (g_np[i].obj == obj) return g_np[i].id;
    for (i = 0; i < g_nh_n; i++) if (g_nh[i].obj == obj) return g_nh[i].id;
    return 0;
}
static int npc_is_synced(unsigned long long id)
{
    int i;
    for (i = 0; i < g_np_n; i++) if (g_np[i].id == id || (g_np[i].lid && g_np[i].lid == id)) return 1;
    for (i = 0; i < g_nh_n; i++) if (g_nh[i].id == id) return 1;
    return 0;
}
/* NPC trigger pulls: the host counts them per NPC and sends the count; a puppet may only pull its trigger as often as
 * its host NPC did (its own paused AI still fired back at the joiner's gunfire); the rest of a refused shot (start_shoot,
 * WeaponFireBullet) is refused too */
static int npc_shot_ok(BYTE *obj, int pull)
{
    int i;
    for (i = 0; i < g_nh_n; i++) if (g_nh[i].obj == obj) { if (pull) g_nh[i].shots++; return 1; }
    for (i = 0; i < g_np_n; i++) if (g_np[i].obj == obj) {
        if (pull) {
            if (g_np[i].shots < g_np[i].e.pulls) { g_np[i].shots++; g_np[i].fires = 1; return 1; }
            g_np[i].supp++; g_np[i].fires = 0; return 0;
        }
        return g_np[i].fires != 0;
    }
    return 1;
}

/* spawn requests: the joiner asks for the archetype of an NPC id its world lacks (NREQ), the host answers with
 * GetEntityName (NARC), the joiner spawns it there and drives it like any other puppet */
#define NREQ_MAGIC 0x5145524Eu
#define NARC_MAGIC 0x4352414Eu
#pragma pack(push, 1)
typedef struct { unsigned magic; unsigned long long id; char name[96]; } NpcArcPkt;
#pragma pack(pop)
static void npc_req_rx(const NpcArcPkt *q)
{
    NpcArcPkt a;
    char code[96];
    if (g_npc_role != 1 || g_ns == INVALID_SOCKET) return;
    memset(&a, 0, sizeof a);
    a.magic = NARC_MAGIC; a.id = q->id;
    snprintf(code, sizeof code, "__out = tostring(GetEntityName('%llu'))", q->id);
    lua_eval(code, a.name, sizeof a.name);
    sendto(g_ns, (char *)&a, sizeof a, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    logf_("npcsync host: the joiner lacks NPC %llu -> sent its name '%s'", q->id, a.name);
}
/* spawn an NPC from a host name: the name itself (reinforcements are named enemy_archetypes.<faction>.<class>), else
 * for a save NPC's instance name (Red_Faction.Assault_Caucasian_38) "enemy_archetypes." + the name without its number */
static unsigned long long npc_spawn_named(const char *name, const float *pos, char *used, size_t un)
{
    char code[240], out[40], alt[120];
    unsigned long long lid;
    int k;
    for (k = 0; k < 2; k++) {
        const char *nm = name;
        if (k == 1) {
            char *u;
            snprintf(alt, sizeof alt, "enemy_archetypes.%s", name);
            u = strrchr(alt, '_');
            if (!u || !u[1] || strspn(u + 1, "0123456789") != strlen(u + 1)) return 0;
            *u = 0; nm = alt;
        }
        snprintf(code, sizeof code, "__out = tostring(SpawnEntityFromArchetype('%s', %.3f, %.3f, %.3f, 0, 0, 0))", nm, pos[0], pos[1], pos[2]);
        lua_eval(code, out, sizeof out);
        lid = strtoull(out, NULL, 10);
        if (lid && out[0] != '-' && lid != ~0ULL) { snprintf(used, un, "%s", nm); return lid; }
    }
    return 0;
}
static void npc_arc_rx(const NpcArcPkt *a)
{
    char name[96], used[120];
    int j;
    unsigned long long lid;
    if (g_npc_role != 2) return;
    for (j = 0; j < g_np_n && g_np[j].id != a->id; j++) ;
    if (j == g_np_n || g_np[j].lid || g_np[j].nospawn) return;
    memcpy(name, a->name, sizeof name); name[sizeof name - 1] = 0;
    if (!name[0] || strchr(name, '\'') || !strcmp(name, "nil") || !strncmp(name, "buddies.", 8)) { g_np[j].nospawn = 1; logf_("npcsync join: no name for NPC %llu ('%s')", a->id, name); return; }
    lid = npc_spawn_named(name, g_np[j].e.pos, used, sizeof used);
    if (!lid) { g_np[j].nospawn = 1; logf_("npcsync join: spawning '%s' for host NPC %llu failed%s", name, a->id, g_np[j].respawn ? ", the puppet stays as it is" : ""); return; }
    if (g_np[j].respawn == 1) {
        /* the fresh NPC exists: now the old one goes, and the puppet is rebuilt on the new entity */
        char rm[96], o2[16];
        snprintf(rm, sizeof rm, "RemoveEntity('%llu') __out = 'ok'", g_np[j].id);
        lua_eval(rm, o2, sizeof o2);
        g_np[j].respawn = 2; g_np[j].state = 0; g_np[j].agent = NULL; g_np[j].obj = NULL; g_np[j].mb = NULL; g_np[j].comp = NULL; g_np[j].mem = NULL;
        g_np[j].wcur = NULL; g_np[j].wmode = 0; g_np[j].wname[0] = 0; g_np[j].wtries = 0;
    }
    g_np[j].lid = lid;
    logf_("npcsync join: spawned '%s' as %llu for host NPC %llu at (%.1f %.1f %.1f)%s", used, lid, a->id, g_np[j].e.pos[0], g_np[j].e.pos[1],
          g_np[j].e.pos[2], g_np[j].respawn == 2 ? ", replacing our own copy" : "");
}
/* NSHT on the joiner: a host NPC hit our avatar there, so our player takes it here from that NPC's puppet */
static void npc_shot_apply(const NpcHitPkt *nk)
{
    void *hd = NULL;
    BYTE *me;
    int j;
    unsigned long long src = nk->npc;
    if (!g_hitsync || g_npc_role != 2 || !g_st_orig[1]) return;
    for (j = 0; j < g_np_n; j++) if (g_np[j].id == nk->npc) { if (g_np[j].lid) src = g_np[j].lid; break; }
    me = entity_obj(g_net_id, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!me || *(void ***)me != &g_st_vt[1][1]) return;
    st_deliver(&nk->h, me, g_st_orig[1], src);
    voice_hurt(nk->h.type, nk->h.amount);
    if (++g_nsht_rx <= 50) logf_("npc shot %u: host NPC %llu hit us (type %d, amount %d, part %08x) -> applied", nk->h.seq, nk->npc, nk->h.type, nk->h.amount, nk->h.part);
}
static void npc_anim_rx(const NpcAnimPkt *a)
{
    int j;
    if (g_npc_role != 2) return;
    for (j = 0; j < g_np_n; j++) if (g_np[j].id == a->id) { memcpy(g_np[j].av, a->v, sizeof g_np[j].av); g_np[j].avok = 1; return; }
}
/* facing: the host entity's yaw arrives in NpcEnt aim[0] (milliradians), but
 * nothing turns a puppet to it: NetPlayer does not rotate the body, clips do (root motion, turn on the spot), so
 * puppets stood 15-160 degrees off. While the host NPC stands, after the puppet's update its actual yaw (whatever the
 * clip made of it) is turned towards the host's, rate limited, with a dead zone. Overwriting the matrix with a yaw of
 * our own every frame fought the clips: puppets twitched (owner). Walking is left alone: a correction there is undone
 * by the next frame (a walking puppet holds a steady ~54 degrees off the host, in any direction; not understood) and
 * only makes the walk jerky. npcface 0 turns it off. */
static int g_npcface = 1;
static DWORD g_np_ft[NPC_MAX];
/* the host NPC stands: its synced velocity (memento +0x70 / +0x84) under 0.25 m/s */
static int npc_standing(int j)
{
    BYTE *m = g_np[j].mem;
    float vx, vy;
    if (!m || IsBadReadPtr(m + 0x70, 0x28)) return 0;
    vx = np_dq(m + 0x70, 15); vy = np_dq(m + 0x84, 15);
    return vx * vx + vy * vy < 0.25f * 0.25f;
}
/* heading of a puppet: FUN_100ab3d0 takes it from the velocity with bit 0 of the state flags (pawn data +0x140 / +0x2D0,
 * +4) clear, else from the aim point plus the weapon's offset (weapon +0xAC). NetPlayer's applier always sets the bit
 * (a remote player aims); AI NPCs walking do not have it (02, puppets 03), so puppets walked ~54 degrees off, sometimes
 * backwards. Before the beautifier update both flags get the host NPC's bit 0 (NpcEnt pad). Measured on A/B, forward
 * against velocity: 55 of 60 samples at -60 degrees, cleared 53 of 57 at 0. npcflag 0 turns it off. */
static int g_npcflag = 1;
static void npc_flags_pre(BYTE *mb)
{
    int j;
    if (g_npc_role != 2 || !g_npcflag) return;
    for (j = 0; j < g_np_n; j++) if (g_np[j].mb == mb) {
        BYTE *pc = *(BYTE **)(mb + 0x10);
        pc = pc ? *(BYTE **)(pc + 0x10) : NULL;        /* pawn comp +0x10 = pawn data */
        if (pc) {
            BYTE b = g_np[j].e.pad & 1;
            pc[0x140 + 4] = (BYTE)((pc[0x140 + 4] & ~1) | b);
            pc[0x2D0 + 4] = (BYTE)((pc[0x2D0 + 4] & ~1) | b);
        }
        return;
    }
}
/* wbp <n> (RE): hardware write breakpoint on row 0 of a walking puppet's matrix on all threads; the next n writes are
 * logged with the writer's address. Set from an exception on our thread, by suspending the others. */
static volatile LONG g_wbp_hits;
static LONG g_wbp_read, g_wbp_max;
static DWORD g_wbp_addr;
static struct { DWORD eip, tid, sp[32]; float v; DWORD u; } g_wbp_ring[64];
static LONG WINAPI wbp_veh(EXCEPTION_POINTERS *ep)
{
    CONTEXT *c = ep->ContextRecord;
    if (ep->ExceptionRecord->ExceptionCode == 0xE0C0DE01u) {
        c->Dr0 = g_wbp_addr; c->Dr7 = g_wbp_addr ? 0xD0001 : 0; c->Dr6 = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_SINGLE_STEP && (c->Dr6 & 1)) {
        LONG i = InterlockedIncrement(&g_wbp_hits) - 1;
        c->Dr6 = 0;
        if (i < 64) {
            int k;
            g_wbp_ring[i].eip = c->Eip; g_wbp_ring[i].tid = GetCurrentThreadId(); g_wbp_ring[i].v = *(float *)g_wbp_addr; g_wbp_ring[i].u = *(DWORD *)g_wbp_addr;
            for (k = 0; k < 32; k++) g_wbp_ring[i].sp[k] = IsBadReadPtr((DWORD *)c->Esp + k, 4) ? 0 : ((DWORD *)c->Esp)[k];
        }
        if (i + 1 >= g_wbp_max) c->Dr7 = 0;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}
static void wbp_set(DWORD addr)
{
    static int veh;
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
    THREADENTRY32 te;
    DWORD me = GetCurrentThreadId(), pid = GetCurrentProcessId();
    int n = 0;
    if (!veh) { veh = 1; AddVectoredExceptionHandler(1, wbp_veh); }
    g_wbp_addr = addr;
    te.dwSize = sizeof te;
    if (snap != INVALID_HANDLE_VALUE) {
        if (Thread32First(snap, &te)) do {
            if (te.th32OwnerProcessID == pid && te.th32ThreadID != me) {
                HANDLE h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, te.th32ThreadID);
                if (h) {
                    CONTEXT c;
                    SuspendThread(h);
                    memset(&c, 0, sizeof c); c.ContextFlags = CONTEXT_DEBUG_REGISTERS;
                    if (GetThreadContext(h, &c)) { c.Dr0 = addr; c.Dr7 = addr ? 0xD0001 : 0; c.Dr6 = 0; if (SetThreadContext(h, &c)) n++; }
                    ResumeThread(h); CloseHandle(h);
                }
            }
        } while (Thread32Next(snap, &te));
        CloseHandle(snap);
    }
    RaiseException(0xE0C0DE01u, 0, 0, NULL);
    logf_("wbp: %s %08lx on %d other threads", addr ? "set on" : "cleared", (unsigned long)addr, n);
}
static void wbp_start(int n)
{
    int j;
    for (j = 0; j < g_np_n; j++) if (g_np[j].obj && g_np[j].mem && !npc_standing(j) && g_np[j].state) {
        g_wbp_hits = 0; g_wbp_read = 0; g_wbp_max = n > 64 ? 64 : n;
        logf_("wbp: puppet %llu", g_np[j].id);
        wbp_set((DWORD)(g_np[j].obj + 0x30));
        return;
    }
    logf_("wbp: no walking puppet now");
}
static void wbp_tick(void)
{
    LONG w = g_wbp_hits;
    if (w > 64) w = 64;
    for (; g_wbp_read < w; g_wbp_read++) {
        char s[300]; int k, o = 0;
        DWORD *q = g_wbp_ring[g_wbp_read].sp;
        for (k = 0; k < 32; k++) if (q[k] > (DWORD)g_base + 0x1000 && q[k] < (DWORD)g_base + 0xE00000) o += snprintf(s + o, sizeof s - o, " %lx", (unsigned long)(q[k] - (DWORD)g_base));
        s[o] = 0;
        logf_("wbp hit: T%lu eip %s%lx row0x %.3f (%08lx), stack%s", (unsigned long)g_wbp_ring[g_wbp_read].tid, g_wbp_ring[g_wbp_read].eip > (DWORD)g_base && g_wbp_ring[g_wbp_read].eip < (DWORD)g_base + 0xE00000 ? "D+" : "abs ",
              (unsigned long)(g_wbp_ring[g_wbp_read].eip > (DWORD)g_base && g_wbp_ring[g_wbp_read].eip < (DWORD)g_base + 0xE00000 ? g_wbp_ring[g_wbp_read].eip - (DWORD)g_base : g_wbp_ring[g_wbp_read].eip), g_wbp_ring[g_wbp_read].v, (unsigned long)g_wbp_ring[g_wbp_read].u, s);
    }
    if (g_wbp_addr && g_wbp_hits >= g_wbp_max) wbp_set(0);
}
static void npc_face(int j, BYTE *obj)
{
    BYTE *m = g_np[j].mem;
    DWORD now = GetTickCount(), ms = now - g_np_ft[j];
    float err, step, a, dt, *r;
    g_np_ft[j] = now;
    if (g_npcface == 2 && m && !npc_standing(j)) {
        static DWORD tl;
        if (now - tl > 500) {
            float vd = atan2f(np_dq(m + 0x84, 15), np_dq(m + 0x70, 15)) * 57.3f, pd = atan2f(*(float *)(obj + 0x34), *(float *)(obj + 0x30)) * 57.3f + 90.0f, off = pd - vd;
            while (off > 180) off -= 360;
            while (off < -180) off += 360;
            tl = now;
            { BYTE *pc = ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
            pc = pc && !IsBadReadPtr(pc + 0x10, 4) ? *(BYTE **)(pc + 0x10) : NULL;
            logf_("facew %llu: forward vs velocity %.0f (host forward vs velocity %.0f) D %08x S %08x", g_np[j].id, off, remainderf(g_np[j].e.aim[0] * 0.0573f + 90.0f - vd, 360.0f),
                  pc ? *(unsigned *)(pc + 0x144) : 0, pc ? *(unsigned *)(pc + 0x2D4) : 0); }
        }
    }
    if (g_npcinterp || !g_npcface || !m || !npc_standing(j) || IsBadWritePtr(obj + 0x30, 0x30)) return;
    r = (float *)(obj + 0x30);
    a = atan2f(r[1], r[0]);
    err = g_np[j].e.aim[0] * 0.001f - a;
    while (err > 3.14159265f) err -= 6.2831853f;
    while (err < -3.14159265f) err += 6.2831853f;
    if (fabsf(err) < 0.05f) return;                      /* ~3 degrees */
    dt = (ms > 100 ? 100 : ms) * 0.001f;
    step = (fabsf(err) > 1.5f ? 6.0f : 3.0f) * dt;       /* rad/s: a late turn catches up, a small error eases out */
    if (fabsf(err) < step) step = fabsf(err);
    a += err < 0 ? -step : step;
    r[0] = cosf(a); r[1] = sinf(a); r[2] = 0;
    r[4] = -r[1]; r[5] = r[0]; r[6] = 0;
    r[8] = 0; r[9] = 0; r[10] = 1;
}
/* after the puppet's update: on the host's path (not dead: a ragdoll is its own; not at a gun or in a vehicle: the seat places it) */
/* npcyaw 1 (default): the game's own NPCs turn full circles on the spot in town fights (0.4 s each; also with one copy, no
 * sync and the original files, spinlog), which the joiner saw as bots spinning. A standing puppet waits while the host's
 * newest states, 300 ms ahead of what is shown, still whirl, then turns the short way; a circle is never completed. */
static int g_npcyaw = 1;
static float g_np_yaw[NPC_MAX];      /* the yaw a puppet is shown with, and when it was set */
static DWORD g_np_yawt[NPC_MAX];
static float npc_yaw_wrap(float d) { while (d > 3.14159265f) d -= 6.2831853f; while (d < -3.14159265f) d += 6.2831853f; return d; }
static float npc_yaw_calm(int j, DWORD now, float want, int shooting)
{
    static float shown[NPC_MAX], acc[NPC_MAX];
    static DWORD at[NPC_MAX], calm[NPC_MAX], held[NPC_MAX], jump[NPC_MAX];
    static unsigned long long who[NPC_MAX];
    unsigned n = g_np_sn[j];
    float d, mx, dt = (float)(now - at[j]) * 0.001f;
    int whirl = 0, stand = 0;
    if (who[j] != g_np[j].id || dt > 1.0f || n < 3) { who[j] = g_np[j].id; at[j] = now; acc[j] = 0; return shown[j] = want; }
    at[j] = now;
    {
        const NpSample *a = &g_np_s[j][(n - 1) & 7], *b = &g_np_s[j][(n - 2) & 7], *c = &g_np_s[j][(n - 3) & 7];
        float dx = a->p[0] - c->p[0], dy = a->p[1] - c->p[1];
        stand = dx * dx + dy * dy < 0.15f * 0.15f;
        /* 40 degrees in a packet: not where it will end. Followed again after 0.5 s without such a jump (0.2 s let the
         * puppet start after every short pause of a whirling NPC: twitching) */
        if (fabsf(npc_yaw_wrap(a->y - b->y)) > 0.7f) jump[j] = a->t | 1;
        whirl = jump[j] && now - jump[j] < 500;
    }
    d = npc_yaw_wrap(want - shown[j]);
    if (fabsf(d) < 0.1f) { if (!calm[j]) calm[j] = now | 1; if (now - calm[j] > 400) acc[j] = 0; } else calm[j] = 0;
    if (!stand) acc[j] = 0;
    else if (!shooting && whirl) return shown[j];
    mx = (stand && !shooting ? 5.0f : 12.0f) * dt;   /* 290 / 690 degrees a second */
    if (d > mx) d = mx; else if (d < -mx) d = -mx;
    if (stand && !shooting && fabsf(acc[j] + d) > 4.7f) {   /* 270 degrees one way without a rest: rest 0.8 s */
        if (!held[j]) held[j] = now | 1;
        if (now - held[j] < 800) return shown[j];
        acc[j] = 0;
    }
    held[j] = 0;
    acc[j] += d;
    return shown[j] = npc_yaw_wrap(shown[j] + d);
}
static void npc_place(int j, BYTE *obj, DWORD now)
{
    static float last[NPC_MAX][3];
    static DWORD lt[NPC_MAX];
    float p[4], *r = (float *)(obj + 0x30), *cur = (float *)(obj + 0x60), d[3], dr;
    unsigned long long veh;
    if (!g_npcinterp || g_np[j].e.hp <= 0 || !npc_interp(j, now, p) || ndp_mounted(g_np[j].id)) return;
    veh = pawn_bb_u64(g_np[j].lid ? g_np[j].lid : g_np[j].id, 0xFD1BA782u);
    if (veh && veh != ~0ULL) return;
    if (lt[j] && now - lt[j] < 200 && now != lt[j]) {
        int i; float st;
        for (i = 0; i < 3; i++) d[i] = cur[i] - last[j][i];
        dr = sqrtf(d[0] * d[0] + d[1] * d[1] + d[2] * d[2]);
        if (dr > g_np_drift[j]) g_np_drift[j] = dr;
        for (i = 0; i < 3; i++) d[i] = p[i] - last[j][i];
        st = sqrtf(d[0] * d[0] + d[1] * d[1] + d[2] * d[2]) * 1000.0f / (float)(now - lt[j]);
        if (st > g_np_step[j]) g_np_step[j] = st;
    }
    lt[j] = now; memcpy(last[j], p, sizeof last[j]);
    if (fabsf(p[0] - cur[0]) >= 0.02f || fabsf(p[1] - cur[1]) >= 0.02f || fabsf(p[2] - cur[2]) >= 0.02f)
        ((void (__attribute__((thiscall)) *)(void *, float, float, float))(g_base + 0x4E01B0))(obj, p[0], p[1], p[2]);
    /* the body's yaw is the host's too, standing or walking: on its own a puppet takes it from a velocity of almost 0 or the
     * aim, and spun on the spot in fights. Rows as in npc_face */
    {
        int shooting = 0;
        if (g_np_firet[j] && now - g_np_firet[j] < 1500) {
            /* shooting: the host's yaw flips by up to 175 degrees every packet then (seen standing, 165 jumps in 90 s), so
             * face where its bullets go. It used to face our player whoever the target was: puppets fighting the host
             * aimed at us without a shot (owner, 2027-01-01). Forward = yaw + 90 degrees (as in npc_face) */
            const float *s = g_np[j].e.shot;
            float sx = s[0] - p[0], sy = s[1] - p[1], q = sx * sx + sy * sy;
            if ((s[0] != 0 || s[1] != 0) && q > 9.0f && q < 150.0f * 150.0f) { p[3] = atan2f(sy, sx) - 1.5707963f; shooting = 1; }
        }
        if (g_npcyaw) { p[3] = npc_yaw_calm(j, now, p[3], shooting); g_np_yaw[j] = p[3]; g_np_yawt[j] = now | 1; }
    }
    if (!IsBadWritePtr(r, 0x30)) {
        r[0] = cosf(p[3]); r[1] = sinf(p[3]); r[2] = 0;
        r[4] = -r[1]; r[5] = r[0]; r[6] = 0;
        r[8] = 0; r[9] = 0; r[10] = 1;
    }
}
/* called after a remote-driven main beautifier's update (mf_call) */
static void npc_anim_apply(BYTE *mb)
{
    static unsigned char own[NANM_VARS], move[NANM_VARS];
    static const unsigned char movev[8] = { 0x00, 0x01, 0x02, 0x0b, 0x1d, 0x34, 0x38, 0x5f };
    static int init;
    unsigned *v;
    int j, k;
    if (g_npc_role != 2 || !g_npcanim) return;
    if (!init) { for (k = 0; k < (int)sizeof g_anim_own; k++) own[g_anim_own[k]] = 1; for (k = 0; k < 8; k++) move[movev[k]] = 1; init = 1; }
    for (j = 0; j < g_np_n; j++)
        if (g_np[j].mb == mb) {
            void *hd3 = NULL;
            BYTE *o3 = entity_obj(g_np[j].lid ? g_np[j].lid : g_np[j].id, &hd3);
            if (hd3) (*(int *)((BYTE *)hd3 + 8))--;
            if (o3 != g_np[j].obj) return;   /* the puppet left the world: its cached entity pointer is stale */
            npc_place(j, o3, GetTickCount());
            if ((v = npc_animvars(o3))) { nms_apply(g_np[j].id, o3, v); ms_watch("puppet", g_np[j].id, v); }
            npc_face(j, o3);
            if (g_np_react[j] && (int)(g_np_react[j] - GetTickCount()) > 0) return;
            if (g_np[j].avok && (v = npc_animvars(o3))) {
                if (!g_np[j].lastact && !g_np[j].lid && (v[0x58] != g_np[j].av[0x58] || v[0x42] != g_np[j].av[0x42])) g_np[j].ownact = 1;
                if (g_np[j].av[0x58] != g_np[j].lastact) {
                    logf_("npcact puppet %llu: host action %d -> %d, puppet graph had %d (v42 %u -> %u)", g_np[j].id, (int)g_np[j].lastact,
                          (int)g_np[j].av[0x58], (int)v[0x58], v[0x42], g_np[j].av[0x42]);
                    g_np[j].lastact = g_np[j].av[0x58];
                }
                /* npcanim 2: also the 15 of those 23 that hold the pose (the MP beautifier keeps puppets combat-ready,
                 * owner: host NPCs calm, puppets weapon up); the 8 that change every frame with the movement stay the
                 * puppet's own (all 23 from the host: puppets walked on the spot) */
                for (k = 0; k < NANM_VARS; k++) if (!own[k] || (g_npcanim == 2 && !move[k])) v[k] = g_np[j].av[k];
                /* while the host NPC stands, its speed / turn inputs too: the puppet's own (v00 2.4 -> 0 while it caught
                 * up with the host position) made it step on the spot */
                {
                    static DWORD gl[NPC_MAX], gs[NPC_MAX];
                    DWORD tn = GetTickCount();
                    unsigned sn = g_np_sn[j];
                    const NpSample *a = &g_np_s[j][(sn - 1) & 7], *b = &g_np_s[j][(sn - 3) & 7];
                    float sp = sn > 3 && a->t != b->t ? sqrtf((a->p[0] - b->p[0]) * (a->p[0] - b->p[0]) + (a->p[1] - b->p[1]) * (a->p[1] - b->p[1])) * 1000.0f / (float)(a->t - b->t) : 0;
                    float own = *(float *)&v[0x00];
                    if (g_np[j].e.hp <= 0 || sp < 1.0f || own > 0.4f * sp) gs[j] = 0;
                    else if (!gs[j]) gs[j] = tn | 1;
                    else if (tn - gs[j] > 400 && tn - gl[j] > 1000) {
                        const float *hv = (const float *)g_np[j].av;
                        const int *ms = (const int *)((const BYTE *)v - 0x10 + 0x220);
                        gl[j] = tn;
                        logf_("glide: puppet %llu moves %.1f m/s, own v00 %.2f v01 %.2f v02 %.2f, host v00 %.2f v01 %.2f v02 %.2f, states %d %d %d, action %d, flag %d, sent vel %.1f %.1f", g_np[j].id, sp, own, *(float *)&v[1], *(float *)&v[2],
                              hv[0], hv[1], hv[2], ms[0], ms[1], ms[2], (int)v[0x58], g_np[j].e.pad & 1, np_dq(g_np[j].mem + 0x70, 15), np_dq(g_np[j].mem + 0x84, 15));
                    }
                }
                if (g_npcface && npc_standing(j)) { v[0x00] = g_np[j].av[0x00]; v[0x01] = g_np[j].av[0x01]; v[0x02] = g_np[j].av[0x02]; }
            }
            return;
        }
}
/* NWPN on the joiner: what the host NPC holds; the puppet is made to hold the same (see npc_weap_fix) */
static void npc_weap_rx(const NpcWeapPkt *w)
{
    int j;
    if (g_npc_role != 2) return;
    for (j = 0; j < g_np_n; j++)
        if (g_np[j].id == w->id) {
            if (strncmp(g_np[j].hw, w->name, 64) || !g_np[j].hset) g_np[j].wtries = 0;
            memcpy(g_np[j].hw, w->name, 64); g_np[j].hw[63] = 0; g_np[j].hcat = w->cat; g_np[j].hset = 1;
            /* a host NPC at a stationary gun reports it as its weapon; given to a puppet it hung at its side: holster */
            if (!strncmp(g_np[j].hw, "weapons.MountedWeapons.", 23)) { g_np[j].hw[0] = 0; g_np[j].hcat = 0; }
            return;
        }
}
/* a puppet that holds something else than its host NPC (its paused AI still switches weapons; idle actions holster
 * them): holster (FUN_1012b340, what HolsterWeapon does), select by category (FUN_1012ce80), and when the puppet does
 * not have that weapon after a select, give it one (pawn_give_weapon); at most every 1.5 s, 4 tries per change */
static void npc_weap_fix(int j, BYTE *obj, DWORD now)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    typedef void *(__fastcall *inv_t)(void *pawn);
    typedef void (__attribute__((thiscall)) *inv0_t)(void *inv);
    typedef void (__attribute__((thiscall)) *sel_t)(void *inv, unsigned *cat);
    void *pawn, *inv;
    if (!g_np[j].hset || !strcmp(g_np[j].wname, g_np[j].hw) || now - g_np[j].wfix < 1500 || g_np[j].wtries >= 4) return;
    if (ndp_mounted(g_np[j].id)) return;   /* at the host's gun: the gun is its weapon (NDP1 mount) */
    g_np[j].wfix = now; g_np[j].wtries++;
    if (!(pawn = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C))) || !(inv = ((inv_t)(g_base + 0x7E140))(pawn))) return;
    if (!g_np[j].hw[0]) ((inv0_t)(g_base + 0x12B340))(inv);
    else if (g_np[j].wtries <= 2 && g_np[j].hcat) { unsigned cat = g_np[j].hcat; ((sel_t)(g_base + 0x12CE80))(inv, &cat); }
    else pawn_give_weapon(obj, g_np[j].hw, "npcweap give");
    logf_("npcweap fix %llu: holds '%s', host holds '%s' -> %s (try %d)", g_np[j].id, g_np[j].wname, g_np[j].hw,
          !g_np[j].hw[0] ? "holster" : g_np[j].wtries <= 2 ? "select" : "give", g_np[j].wtries);
}
static void npc_join_find_cb(unsigned long long id, BYTE *obj, BYTE *agent, void *ctx)
{
    int j;
    (void)obj; (void)ctx;
    for (j = 0; j < g_np_n; j++) if ((g_np[j].lid ? g_np[j].lid == id : g_np[j].id == id && !(id >> 63)) && !g_np[j].agent) g_np[j].agent = agent;
}
/* per synced NPC: shots seen (start_shoot events), health; host and joiner lines compare by id */
static void npc_stat(void)
{
    int i;
    for (i = 0; i < g_nh_n; i++) {
        float mx; void *hd = NULL; BYTE *o = entity_obj(g_nh[i].id, &hd);
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        logf_("npcstat %llu: trigger pulls %u (fire-bit bursts %u) hp %.0f", g_nh[i].id, g_nh[i].shots, g_nh[i].fires, o ? npc_hp(o, &mx) : -2.0f);
    }
    for (i = 0; i < g_np_n; i++)
        logf_("npcstat %llu: host pulls %u, puppet pulls %u, refused %u, hp %.0f state %d%s%s", g_np[i].id, g_np[i].e.pulls, g_np[i].shots, g_np[i].supp, g_np[i].e.hp, g_np[i].state,
              g_np[i].lid ? " spawned here" : "", g_np[i].gone ? " GONE" : "");
    logf_("npcstat done: npc shots at players sent %u applied %u dropped %u, npc hits sent %u applied %u dropped %u", g_nsht_tx, g_nsht_rx, g_nsht_blocked,
          g_nhit_tx, g_nhit_rx, g_nhit_blocked);
}

/* the joiner's own world must not run NPCs of its own: NPCs it spawns at runtime (alarm reinforcements, patrols; their ids
 * have the high bit set, save NPCs do not) fought and killed the joiner's player. They are removed (RemoveEntity); the
 * host's versions come as puppets. Kept: our puppets, players, the avatar, buddies. */
static unsigned long long g_nr[32];
static int g_nr_n;
static unsigned long long g_nkeep[32];
static int g_nkeep_n;
static BYTE *g_npaused[160];
static int g_npaused_n;
static void npc_join_local_cb(unsigned long long id, BYTE *obj, BYTE *agent, void *ctx)
{
    int j;
    (void)obj; (void)agent; (void)ctx;
    npc_join_find_cb(id, obj, agent, ctx);
    /* every NPC of the save is paused as soon as it is found, before the host's packets make it a puppet */
    if (!(id >> 63) && id != g_net_id && id != g_av_id && agent) {
        for (j = 0; j < g_npaused_n && g_npaused[j] != agent; j++) ;
        if (j == g_npaused_n && g_npaused_n < 160) {
            ((void (__attribute__((thiscall)) *)(void *, char))(*(void ***)agent)[0x164 / 4])(agent, 1);
            g_npaused[g_npaused_n++] = agent;
            if (g_npaused_n <= 3 || g_npaused_n % 20 == 0) logf_("npcsync join: paused the AI of %d NPCs so far (last %llu)", g_npaused_n, id);
        }
    }
    if (id == g_net_id || id == g_av_id || g_nr_n >= 32) return;
    for (j = 0; j < g_np_n; j++) if (g_np[j].lid == id || g_np[j].id == id) {
        /* the world brought the original after we spawned a copy for it: the copy is the puppet, the original goes */
        if (g_np[j].id == id && g_np[j].lid && g_np[j].lid != id) g_nr[g_nr_n++] = id;
        return;
    }
    for (j = 0; j < g_nkeep_n; j++) if (g_nkeep[j] == id) return;
    if (!(id >> 63)) {
        /* a save NPC within 60 m of us that the host has not reported 10 s into the session: dead or gone on the host
         * (the joiner loaded an older save) - unless the host's list was full */
        void *hd = NULL;
        BYTE *me;
        float dx, dy;
        if (!g_np_first || (int)(GetTickCount() - g_np_first) < 10000 || g_np_hostcount >= NPC_MAX) return;
        me = entity_obj(g_net_id, &hd);
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (!me) return;
        {
            /* after a jump of our player (teleport, respawn, fast vehicle) the host has not had time to report the NPCs
             * here: without this wait they were deleted on arrival and never came back as puppets */
            static float lastp[2];
            static DWORD jumped;
            float mx = *(float *)(me + 0x60) - lastp[0], my = *(float *)(me + 0x64) - lastp[1];
            if (mx * mx + my * my > 30.0f * 30.0f) { jumped = GetTickCount(); lastp[0] = *(float *)(me + 0x60); lastp[1] = *(float *)(me + 0x64); }
            if (GetTickCount() - jumped < 15000) return;
            lastp[0] = *(float *)(me + 0x60); lastp[1] = *(float *)(me + 0x64);
        }
        dx = *(float *)(obj + 0x60) - *(float *)(me + 0x60); dy = *(float *)(obj + 0x64) - *(float *)(me + 0x64);
        if (dx * dx + dy * dy > 60.0f * 60.0f) return;
    }
    g_nr[g_nr_n++] = id;
}
/* The joiner's reinforcement manager (singleton [11655274], ticked from the AI world at 95FBEF) kept creating squads:
 * it fills free places up to its limits (FUN_1092ac90: 20 infantry, 5 vehicles), so every RemoveEntity below made
 * room for the next squad. On A/B 606 NPCs in 5 min were spawned, shot at the player for up to 4 s and were removed,
 * which is what "NPCs vanish while shooting" was. The joiner's world must not decide this at all (the host's
 * reinforcements arrive as NREQ/NARC puppets through SpawnEntityFromArchetype, a separate path), so its tick returns at
 * once and the capacity check always says no (both are called only for AI spawning; the check's callers skip the
 * spawn and release their references normally). */
static void reinf_tick(void)
{
    static const BYTE t0[3] = { 0x55, 0x8B, 0xEC }, c0[5] = { 0x8B, 0x44, 0x24, 0x08, 0x85 };
    static const BYTE t1[3] = { 0xC2, 0x04, 0x00 }, c1[5] = { 0x33, 0xC0, 0xC2, 0x08, 0x00 };
    static int state;                /* 0 not applied, 1 applied, -1 unexpected bytes */
    BYTE *t = g_base + 0x92E0B0, *c = g_base + 0x92AC90;
    DWORD o1, o2;
    int want = g_reinfblock != 0;
    if (state < 0 || state == want) return;
    if (memcmp(t, want ? t0 : t1, 3) || memcmp(c, want ? c0 : c1, 5)) { state = -1; logf_("reinforcements: unexpected code at 92E0B0 / 92AC90, not patched"); return; }
    VirtualProtect(t, 3, PAGE_EXECUTE_READWRITE, &o1); VirtualProtect(c, 5, PAGE_EXECUTE_READWRITE, &o2);
    memcpy(t, want ? t1 : t0, 3); memcpy(c, want ? c1 : c0, 5);
    VirtualProtect(t, 3, o1, &o1); VirtualProtect(c, 5, o2, &o2);
    FlushInstructionCache(GetCurrentProcess(), t, 3); FlushInstructionCache(GetCurrentProcess(), c, 5);
    state = want;
    logf_("reinforcements: the joiner's own spawning is %s", want ? "off (the host decides)" : "on");
}
/* npcdiff 1: one line a second per live puppet: how far it is from the host's NPC, and which move state each has */
static void npc_diff(int j, BYTE *obj, DWORD now)
{
    static DWORD t[NPC_MAX];
    const NpcEnt *e = &g_np[j].e;
    const BYTE *m = g_np[j].mem;
    float dx, dy, dz, a, err, vx, vy, ref[4];
    const int *ms = NULL;
    unsigned *v;
    int i;
    if (!g_npcdiff || e->hp <= 0 || now - t[j] < 1000) return;
    t[j] = now;
    if (!g_npcinterp || !npc_interp(j, now, ref)) memcpy(ref, e->pos, 12);   /* against the path it should be on */
    dx = *(float *)(obj + 0x60) - ref[0]; dy = *(float *)(obj + 0x64) - ref[1]; dz = *(float *)(obj + 0x68) - ref[2];
    a = atan2f(*(float *)(obj + 0x34), *(float *)(obj + 0x30));
    err = e->aim[0] * 0.001f - a;
    while (err > 3.14159265f) err -= 6.2831853f;
    while (err < -3.14159265f) err += 6.2831853f;
    vx = np_dq((BYTE *)m + 0x70, 15); vy = np_dq((BYTE *)m + 0x84, 15);
    if ((v = npc_animvars(obj))) ms = (const int *)((const BYTE *)v - 0x10 + 0x220);
    for (i = 0; i < 128 && g_nms_j[i].id != g_np[j].id; i++) ;
    logf_("npcdiff %llu: off %.2f m (z %+.2f), yaw %+.0f, host speed %.1f, flag %d, layer0 here %x host %x, age %lu ms, hp %.0f, step max %.1f m/s, drift max %.2f m",
          g_np[j].id, sqrtf(dx * dx + dy * dy), dz, err * 57.3f, sqrtf(vx * vx + vy * vy), e->pad & 1, ms ? ms[0] : -1,
          i < 128 ? g_nms_j[i].ms[0] : -1, (unsigned long)(now - g_np[j].last), e->hp, g_np_step[j], g_np_drift[j]);
    g_np_step[j] = 0; g_np_drift[j] = 0;
}
static void npc_join_tick(DWORD now)
{
    wbp_tick();
    tgtav_tick();
    static DWORD last_find;
    static int need_agent;
    int j, k;
    if (g_npc_role != 2) return;
    join_ready_ms(now);   /* starts its clock when our player enters the world */
    reinf_tick();
    static IncScan js;
    /* an NPC we just spawned for the host runs its own AI until the scan has found its agent: don't wait 3 s for that */
    if (!js.busy && now - last_find > (need_agent ? 300u : 3000u)) { g_nr_n = 0; last_find = now; need_agent = 0; npc_scan_step(&js, 0, npc_join_local_cb, NULL); }
    if (js.busy && npc_scan_step(&js, 16u << 20, npc_join_local_cb, NULL)) {
        last_find = now;
        for (k = 0; k < g_nr_n; k++) {
            char code[120], name[96];
            snprintf(code, sizeof code, "__out = tostring(GetEntityName('%llu'))", g_nr[k]);
            lua_eval(code, name, sizeof name);
            if (!strncmp(name, "buddies.", 8) || !strncmp(name, "player.", 7)) { if (g_nkeep_n < 32) g_nkeep[g_nkeep_n++] = g_nr[k]; continue; }
            {
                void *hd = NULL;
                BYTE *o = entity_obj(g_nr[k], &hd);
                float p[3] = { 0, 0, 0 };
                char o2[16];
                if (hd) (*(int *)((BYTE *)hd + 8))--;
                if (o) memcpy(p, o + 0x60, sizeof p);
                snprintf(code, sizeof code, "RemoveEntity('%llu')", g_nr[k]);
                lua_eval(code, o2, sizeof o2);
                logf_("npcsync join: removed our own NPC %llu (%s) at (%.0f %.0f %.0f) - %s", g_nr[k], name, p[0], p[1], p[2], (g_nr[k] >> 63) ? "the host runs NPCs" : "not on the host (dead or gone there)");
            }
        }
    }
    for (j = 0; j < g_np_n; j++) {
        typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
        void *hd = NULL;
        BYTE *obj = entity_obj(g_np[j].lid ? g_np[j].lid : g_np[j].id, &hd), *m;
        NpcEnt *e = &g_np[j].e;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        /* ids with the high bit are handed out by each game on its own: an entity here with the id of a host's NPC is
         * something else (2027-01-01: one without an AI agent was taken for the NPC, which was then never spawned and
         * shot both players unseen) */
        if (obj && !g_np[j].lid && (g_np[j].id >> 63) && g_np[j].state == 0) {
            static unsigned long long told;
            if (told != g_np[j].id) { told = g_np[j].id; logf_("npcsync join: our own entity has the id of host NPC %llu (object vt %lx) - ignored", g_np[j].id, (unsigned long)(*(DWORD *)obj - (DWORD)g_base)); }
            obj = NULL;
        }
        if (!obj) {
            /* not in this world (spawned on the host after the save): ask for its archetype, at most every 3 s */
            if (g_np[j].state == 1 && !g_np[j].gone) { g_np[j].gone = 1; logf_("npcsync join: puppet %llu is gone from this world", g_np[j].id); }
            if (g_np[j].state == 1) {
                /* the entity is gone (streamed out): forget it, so that a copy that comes back or is spawned becomes a puppet again */
                g_np[j].state = 0; g_np[j].lid = 0; g_np[j].agent = NULL; g_np[j].obj = NULL; g_np[j].mb = NULL; g_np[j].comp = NULL; g_np[j].mem = NULL;
                g_np[j].wcur = NULL; g_np[j].wmode = 0; g_np[j].wname[0] = 0; g_np_drv[j] = NULL;
            }
            {
                /* a save NPC the host reports within 60 m of us, missing here for 8 s: our world will not bring it, so spawn it */
                void *hd2 = NULL;
                BYTE *me = entity_obj(g_net_id, &hd2);
                float dx = me ? e->pos[0] - *(float *)(me + 0x60) : 999, dy = me ? e->pos[1] - *(float *)(me + 0x64) : 999;
                if (hd2) (*(int *)((BYTE *)hd2 + 8))--;
                if (me && now - g_np[j].last < 1500 && dx * dx + dy * dy < 60.0f * 60.0f) { if (!g_np_miss[j]) g_np_miss[j] = now | 1; }
                else g_np_miss[j] = 0;
            }
            /* only NPCs spawned during play (ids with the high bit): a save NPC can simply not be streamed in yet, and
             * spawning one made a second copy next to the original */
            if (g_np[j].state == 0 && ((g_np[j].id >> 63) || g_np_rm[j] || (g_np_miss[j] && (int)(now - g_np_miss[j]) > 8000 && join_ready_ms(now) > 20000 && g_np_first && (int)(now - g_np_first) > 20000)) && !g_np[j].lid && !g_np[j].nospawn && e->hp > 0 && now - g_np[j].last < 1500 && now - g_np[j].req > 3000 && g_ns != INVALID_SOCKET) {
                NpcArcPkt q;
                memset(&q, 0, sizeof q); q.magic = NREQ_MAGIC; q.id = g_np[j].id; g_np[j].req = now;
                logf_("npcsync join: asking for NPC %llu (slot %d, high bit %d, removed %d, missing %ld ms, ready %lu ms, packets %ld ms)", g_np[j].id, j, (int)(g_np[j].id >> 63), g_np_rm[j],
                      g_np_miss[j] ? (long)(int)(now - g_np_miss[j]) : 0l, (unsigned long)join_ready_ms(now), g_np_first ? (long)(int)(now - g_np_first) : 0l);
                sendto(g_ns, (char *)&q, sizeof q, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
            }
            continue;
        }
        if (g_np[j].state == 0) {
            BYTE *comp = NULL, *bc;
            void **cs = *(void ***)(obj + 0x9C);
            int n = *(int *)(obj + 0xA0);
            if (!g_np[j].agent) { need_agent = 1; continue; }
            ((void (__attribute__((thiscall)) *)(void *, char))(*(void ***)g_np[j].agent)[0x164 / 4])(g_np[j].agent, 1);
            for (k = 0; cs && k < n && k < 64; k++) if (cs[k] && !IsBadReadPtr(cs[k], 4) && *(DWORD *)cs[k] == (DWORD)(g_base + 0xE1AE00)) { comp = cs[k]; break; }
            if (!comp) { comp = ((np_factory_t)(g_base + 0x40840))(); if (!comp) continue; ((np_addcomp_t)(g_base + 0x4E0D80))(obj, comp); }
            m = *(BYTE **)(comp + 0x170);
            if (!m) m = ((np_factory_t)(g_base + 0x40110))();
            if (!m) continue;
            *(unsigned *)(comp + 0x40) = 1; comp[0x44] = 1; *(unsigned *)(comp + 0x164) = 1; *(BYTE **)(comp + 0x170) = m;
            *(float *)(m + 0x13C) = e->hp > 0 ? e->hp : 0; m[0x134] = 1; *(unsigned *)(m + 0x14C) = (unsigned)e->hpmax; m[0x148] = 1;
            np_pos(m + 4, e->pos); np_pos(m + 0x1A4, e->pos);
            g_np[j].comp = comp; g_np[j].mem = m; g_np[j].state = 1; g_np[j].obj = obj;
            if (g_hitsync) st_hook_npc(obj);
            np_slot(obj, 0x2C, 0x608487bc, 0xFFFFFFFFu, 0xFFFFFFFFu);
            bc = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4));
            if (bc) { mf_install(bc); g_np[j].mb = *(BYTE **)(bc + 0x28); }
            logf_("npcsync join: NPC %llu%s is a puppet now (FE4090 %s, agent %p paused, comp %p, memento %p, main vt %08x, hp %.0f/%.0f)", g_np[j].id, g_np[j].lid ? " (spawned here)" : "",
                  ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFE4090)) ? "yes" : "NO", g_np[j].agent,
                  comp, m, bc && *(void **)(bc + 0x28) ? **(unsigned **)(bc + 0x28) : 0, e->hp, e->hpmax);
            continue;
        }
        if (g_npcrespawn && g_np[j].ownact && !g_np[j].respawn && !g_np[j].lid && g_ns != INVALID_SOCKET) {
            /* its graph runs an action of its own (started before the session connected) that the host's inputs do not
             * stop: replace the NPC by a fresh one of the same archetype (NREQ/NARC as for the host's spawns) */
            NpcArcPkt q;
            memset(&q, 0, sizeof q); q.magic = NREQ_MAGIC; q.id = g_np[j].id;
            sendto(g_ns, (char *)&q, sizeof q, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
            g_np[j].respawn = 1; g_np[j].req = now;
            logf_("npcsync join: puppet %llu runs an action of its own, asking for its archetype to respawn it", g_np[j].id);
        }
        m = g_np[j].mem;
        if (!m) continue;
        if (!g_np[j].mb) {
            /* a fresh spawn can lack its third-person beautifier when it becomes a puppet ("main vt 00000000"); the update
             * hook that moves the puppet sits on it, and without a second try the puppet stood at its spawn point while
             * the host's NPC fought elsewhere (2027-01-01: 44 m off, unseen by the joiner) */
            BYTE *bc = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4));
            if (bc && *(BYTE **)(bc + 0x28)) {
                mf_install(bc); g_np[j].mb = *(BYTE **)(bc + 0x28);
                logf_("npcsync join: puppet %llu got its main beautifier late (vt %08x), it moves now", g_np[j].id, **(unsigned **)(bc + 0x28));
            }
        }
        if (e->hp > 0 && g_np[j].mb && !ndp_mounted(g_np[j].id)) {
            /* the network base beautifier (E16E98) takes speed and shots from the packets. The game replaced it with its own
             * (E0F010) when it finished building an NPC we had already taken over: that puppet moved at the host's speed with
             * a slow walk clip (owner: "one NPC just glides") and its shots were not replayed */
            static DWORD bchk[NPC_MAX];
            BYTE *bc = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4)), *bb = bc ? *(BYTE **)(bc + 0x2C) : NULL;
            if (bc && now - bchk[j] > 500 && (!bb || (*(void ***)bb != g_nbt_vt && *(unsigned *)bb != (unsigned)(g_base + 0xE16E98)))) {
                bchk[j] = now;
                logf_("npcsync join: puppet %llu has base beautifier vt %x, network one put back", g_np[j].id, bb ? *(unsigned *)bb - (unsigned)g_base : 0);
                np_slot(obj, 0x2C, 0x608487bc, 0xFFFFFFFFu, 0xFFFFFFFFu);
            }
        }
        /* the host stopped reporting a live NPC near us while its other NPCs still arrive and its list is not full: it left
         * the host's world (seen after the host's player was moved 80 m: two puppets stood frozen for 190 s). No statues */
        if (e->hp > 0 && now - g_np[j].last > 8000 && now - g_np_lastrx < 1000 && g_np_hostcount < NPC_MAX) {
            void *hd2 = NULL;
            BYTE *me = entity_obj(g_net_id, &hd2);
            float dx = me ? *(float *)(obj + 0x60) - *(float *)(me + 0x60) : 999, dy = me ? *(float *)(obj + 0x64) - *(float *)(me + 0x64) : 999;
            if (hd2) (*(int *)((BYTE *)hd2 + 8))--;
            if (dx * dx + dy * dy < 60.0f * 60.0f) {
                char rm[96], o2[16];
                snprintf(rm, sizeof rm, "RemoveEntity('%llu') __out = 'ok'", g_np[j].lid ? g_np[j].lid : g_np[j].id);
                lua_eval(rm, o2, sizeof o2);
                logf_("npcsync join: puppet %llu removed, the host has not reported it for %lu ms", g_np[j].id, (unsigned long)(now - g_np[j].last));
                g_np[j].state = 0; g_np[j].lid = 0; g_np[j].agent = NULL; g_np[j].obj = NULL; g_np[j].mb = NULL; g_np[j].comp = NULL; g_np[j].mem = NULL;
                g_np[j].wcur = NULL; g_np[j].wmode = 0; g_np[j].wname[0] = 0; g_np[j].gone = 1; g_np_drv[j] = NULL; g_np_rm[j] = 1;
                continue;
            }
        }
        npc_diff(j, obj, now);
        npc_weap_watch("puppet", g_np[j].id, obj, &g_np[j].wcur, &g_np[j].wmode, g_np[j].wname, &g_np[j].wcat);
        npc_weap_fix(j, obj, now);
        {
            BYTE *pwc = ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
            g_np_drv[j] = pwc ? ((void *(__attribute__((thiscall)) *)(void *))(*(void ***)pwc)[0x78 / 4])(pwc) : NULL;
        }
        if (e->hp > 0 && !ndp_mounted(g_np[j].id)) {
            /* an NPC taken over while it rests at a smart terrain point (sits, leans, smokes) stays in that state of its
             * pawn graph: the order to end it came from its AI, which is paused here. startshooting is only taken in
             * xIdle, so such a puppet aimed and never fired (0 bullets for 224 of the host's shots). When the host's NPC
             * fights, ours leaves the point too: kill_stp -> xIdle */
            static DWORD stpt[NPC_MAX];
            static unsigned pulls0[NPC_MAX];
            int shot = e->pulls != pulls0[j];
            BYTE *sst = pawn_state_of(obj);
            pulls0[j] = e->pulls;
            if (sst && state_takes(sst, 0xB66604ADu) && now - stpt[j] > 1000) {
                /* an NPC spawned here starts in "Inactive"; the order to leave it is its AI's too. All spawned puppets
                 * (reinforcements) stood in it and none ever fired */
                static unsigned alog;
                BYTE *pw = ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
                stpt[j] = now;
                if (pw) pawn_state_event(pw, 0xB66604ADu);
                if (alog++ < 60) logf_("stp: puppet %llu was inactive -> activate", g_np[j].id);
            } else if (sst && *(unsigned *)sst == (unsigned)(g_base + 0xF481A4) && (shot || (e->ast >= 3 && e->ast <= 5)) && now - stpt[j] > 1000) {
                static unsigned nlog;
                BYTE *pw = ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
                stpt[j] = now;
                if (pw) pawn_state_event(pw, 0x0BF63BECu);
                if (nlog++ < 60) logf_("stp: puppet %llu still rested at a smart terrain point, the host's fights (state %u%s) -> kill_stp", g_np[j].id, e->ast, shot ? ", shot" : "");
            }
        }
        if (g_nmssync) mount_tick(g_np[j].id, g_np[j].lid ? g_np[j].lid : g_np[j].id, obj, now, e->hp > 0);
        { float ip[4]; np_pos(m + 4, g_npcinterp && npc_interp(j, now, ip) ? ip : e->pos); }
        if (g_almsync && e->ast <= 10 && g_np[j].agent && !IsBadReadPtr(g_np[j].agent + 0x274, 8)) {
            *(int *)(g_np[j].agent + 0x274) = e->ast;
            if (e->ast2 <= 10) *(int *)(g_np[j].agent + 0x278) = e->ast2;
            if (e->zk != 0xFF && !IsBadReadPtr(g_np[j].agent + 0x998, 8)) { *(int *)(g_np[j].agent + 0x998) = e->zk; g_np[j].agent[0x99C] = e->zf; }
        }
        for (k = 0; k < 3; k++) { *(int *)(m + 0x78 + 0x14 * k) = e->vel[k]; m[0x74 + 0x14 * k] = 1; }
        {
            /* height: NetPlayer corrects position errors only above 1.5 m and a puppet's controller keeps the packet's
             * z velocity (0 standing), so a puppet that got lifted (onto a crate) stayed in the air (+1.4 m measured).
             * The error goes into the z velocity. */
            float ez = e->pos[2] - *(float *)(obj + 0x68);
            unsigned bits = *(unsigned *)(m + 0x98 + 0x10);
            if (g_npcz && !g_npcinterp && e->hp > 0 && fabsf(ez) > 0.15f && bits && bits < 31) {
                float vz = ez * 3.0f;
                if (vz > 3.0f) vz = 3.0f; if (vz < -3.0f) vz = -3.0f;
                *(int *)(m + 0xA0) = e->vel[2] + (int)(vz * ((1u << bits) - 1) / 15.0f);
                /* real floating only: above a standing host by 0.35 m, or 1 m off, for 0.5 s. A running NPC's height from
                 * 5 packets a second lags on slopes by that much all the time (96 snaps in 20 s: a twitch of its own) */
                if (!((ez < -0.35f && npc_standing(j)) || fabsf(ez) > 1.0f)) g_npcz_t[j] = 0;
                else if (!g_npcz_t[j]) g_npcz_t[j] = now | 1;
                if (g_npcz_t[j] && now - g_npcz_t[j] > 500) {
                    g_npcz_t[j] = 0;
                    /* the velocity does not always win: a standing puppet was seen rising at 0.1 m/s against it, up to
                     * NetPlayer's teleport at 5 m (owner: floating in the air). Same call as that teleport, sooner */
                    /* through the entity: g_np[j].mb goes stale when a dying NPC changes beautifier (crash on B, D+.. P+e14c) */
                    BYTE *pd2 = ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
                    pd2 = pd2 && !IsBadReadPtr(pd2 + 0x10, 4) ? *(BYTE **)(pd2 + 0x10) : NULL;
                    if (pd2 && IsBadReadPtr(pd2 + 0x2D0, 0xC0)) pd2 = NULL;
                    g_npcz_snaps++;
                    if (now - g_npcz_log > 2000) {
                        g_npcz_log = now;
                        logf_("npcz: puppet %llu %.2f m off the host's height (%.2f, host %.2f), snap %u; vz desired %.2f actual %.2f, sent %.2f", g_np[j].id, -ez, *(float *)(obj + 0x68), e->pos[2], g_npcz_snaps,
                              pd2 ? *(float *)(pd2 + 0x140 + 0xB8) : 0, pd2 ? *(float *)(pd2 + 0x2D0 + 0xB8) : 0, np_dq(m + 0x98, 15));
                    }
                    ((void (__attribute__((thiscall)) *)(void *, float, float, float))(g_base + 0x4E01B0))(obj, *(float *)(obj + 0x60), *(float *)(obj + 0x64), e->pos[2]);
                }
            }
        }
        { static const int aimf[4] = { 0xAC, 0xC0, 0xD4, 0xE8 }; for (k = 0; k < 4; k++) { *(int *)(m + aimf[k] + 8) = k && !(e->pad & 2) ? e->aim[k] : 0; m[aimf[k] + 4] = 1; } }
        if (g_npcfire && g_mountstate && e->hp > 0 && ndp_mounted(g_np[j].id)) mount_fire(j, obj, e->pulls, e->shot, now);
        /* the look and body yaw go with the yaw it is shown with: the host's own whirled on in the torso */
        if (g_npcyaw && g_np_yawt[j] && now - g_np_yawt[j] < 500) { np_q(m + 0xC0, g_np_yaw[j], 360.0f); np_q(m + 0xE8, g_np_yaw[j], 360.0f); }
        {
            /* replay the host's trigger pulls and, while shooting, look at the target (our player) */
            static unsigned fired[NPC_MAX];
            static DWORD fire_t[NPC_MAX];
            static unsigned char seen[NPC_MAX];
            void *hd3 = NULL;
            BYTE *me3 = entity_obj(g_net_id, &hd3);
            if (hd3) (*(int *)((BYTE *)hd3 + 8))--;
            if (!seen[j]) { seen[j] = 1; fired[j] = e->pulls; }
            nbt_point(g_np[j].id, obj);
            if (g_npcfire && me3 && e->hp > 0 && !ndp_mounted(g_np[j].id)) {   /* gunners: the gun and mount_tick do it; stopshooting knocked them off */
                float t[3], dx, dy, dz, h;
                t[0] = *(float *)(me3 + 0x60); t[1] = *(float *)(me3 + 0x64); t[2] = *(float *)(me3 + 0x68) + 1.2f;
                {
                    /* the host's impact point, when the host sent one near this puppet: shots then land where they did there */
                    float sx = e->shot[0] - *(float *)(obj + 0x60), sy = e->shot[1] - *(float *)(obj + 0x64);
                    if ((e->shot[0] != 0 || e->shot[1] != 0) && sx * sx + sy * sy > 3.0f * 3.0f && sx * sx + sy * sy < 150.0f * 150.0f) { t[0] = e->shot[0]; t[1] = e->shot[1]; t[2] = e->shot[2]; }
                    else if (e->shot[0] != 0 || e->shot[1] != 0) {
                        /* it hit its own cover: aimed at that point the puppet looked at the floor. Level, the way it faces */
                        t[0] = *(float *)(obj + 0x60) - 20.0f * sinf(g_np_yaw[j]); t[1] = *(float *)(obj + 0x64) + 20.0f * cosf(g_np_yaw[j]); t[2] = *(float *)(obj + 0x68) + 1.5f;
                    }
                }
                dx = t[0] - *(float *)(obj + 0x60); dy = t[1] - *(float *)(obj + 0x64); dz = t[2] - (*(float *)(obj + 0x68) + 1.5f);
                h = sqrtf(dx * dx + dy * dy);
                {
                    /* only fresh trigger pulls: a backlog replayed 110 ms apart kept a puppet firing from cover or while reloading */
                    static unsigned seen_p[NPC_MAX];
                    static DWORD pull_t[NPC_MAX];
                    if (e->pulls != seen_p[j]) { seen_p[j] = e->pulls; pull_t[j] = now; }
                    if (now - pull_t[j] > 250) { if (e->pulls != fired[j]) g_npf_stale[j] += e->pulls - fired[j]; fired[j] = e->pulls; }
                }
                if (e->pulls != fired[j] && now - fire_t[j] >= 90) {
                    if (e->pulls - fired[j] > 2) fired[j] = e->pulls - 1;
                    fired[j]++; fire_t[j] = now; g_np_firet[j] = now;
                    if (h >= 80.0f) g_npf_skip[j][0]++; else if (!npc_layer0_ok(obj)) g_npf_skip[j][1]++; else if (ndp_mounted(g_np[j].id)) g_npf_skip[j][2]++; else g_npf_shown[j]++;
                    if (h < 80.0f && npc_layer0_ok(obj) && !ndp_mounted(g_np[j].id)) { static unsigned logged; static const float mo[3] = { 0, 0, 1.5f }; int q; /* fire block only, as the avatar's default (state) mode: NetPlayer hands it to the weapon; direct calls crashed */ *(int *)(m + 0x1A0) = -1; m[0x19C] = 1; *(unsigned *)(m + 0x218) = 0xFFFFFFFFu; *(unsigned *)(m + 0x21C) = 0xFFFFFFFFu; m[0x214] = 1; np_pos(m + 0x1A4, t); for (q = 0; q < 3; q++) np_q(m + 0x220 + 0x14 * q, mo[q], 3.0f); if (g_npcfirevar) npc_fire(obj, t); if (logged++ < 30) logf_("npcfire: puppet %llu fired (%u of %u) at (%.1f %.1f %.1f), host impact (%.1f %.1f %.1f)", g_np[j].id, fired[j], e->pulls, t[0], t[1], t[2], e->shot[0], e->shot[1], e->shot[2]); }
                }
                if (fire_t[j] == now) {
                    /* research: shots asked for against bullets made, with the weapon's state */
                    static unsigned sh[NPC_MAX], b0[NPC_MAX], lg[NPC_MAX];
                    unsigned bn = nbt_count(g_np[j].id);
                    if (bn != b0[j]) { b0[j] = bn; sh[j] = 0; }
                    if ((++sh[j] == 4 || (sh[j] == 1 && bn)) && lg[j]++ < 8) {
                        void *pw = ((np_getcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C));
                        void *iv = pw ? ((void *(__fastcall *)(void *))(g_base + 0x7E140))(pw) : NULL;
                        BYTE *wc = iv ? ((BYTE *(__attribute__((thiscall)) *)(void *))(g_base + 0x127DA0))(iv) : NULL, *y = wc ? *(BYTE **)(wc + 0x24) : NULL;
                        BYTE *bc = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4)), *bb = bc ? *(BYTE **)(bc + 0x2C) : NULL;
                        BYTE *cs = pawn_state_of(obj);
                        logf_("shotstate %llu %s: state vt %x, bullets %u, base %s, '%s', state %d %d %d %d %d %d, 5A %u, ammo %d, v58 %d", g_np[j].id, sh[j] == 4 ? "SILENT" : "ok", cs ? *(unsigned *)cs - (unsigned)g_base : 0, bn,
                              bb && *(void ***)bb == g_nbt_vt ? "hooked" : "OTHER", g_np[j].wname, y ? *(int *)(y + 0x18) : -9, y ? *(int *)(y + 0x1C) : -9, y ? *(int *)(y + 0x20) : -9,
                              y ? *(int *)(y + 0x24) : -9, y ? *(int *)(y + 0x28) : -9, y ? *(int *)(y + 0x2C) : -9, y ? y[0x5A] : 0,
                              y && *(BYTE **)(y + 4) ? *(int *)(*(BYTE **)(y + 4) + 0xBC) : -9, (int)g_np[j].av[0x58]);
                    }
                }
                if (fire_t[j] && now - fire_t[j] < 1500 && h < 80.0f) {
                    float yaw = atan2f(-dx, dy), pitch = atan2f(dz, h);
                    if (fabsf(pitch) > 0.45f) {
                        static DWORD sl;
                        if (now - sl > 500) { sl = now; logf_("steep: puppet %llu aims %.0f deg, impact %.1f m away, %.1f m up, host pitch raw %d", g_np[j].id, pitch * 57.3f, h, dz, e->aim[2]); }
                    }
                    np_q(m + 0xAC, pitch, 360.0f); np_q(m + 0xC0, yaw, 360.0f); np_q(m + 0xD4, pitch, 360.0f); np_q(m + 0xE8, yaw, 360.0f);
                }
            }
        }
        {
            /* 0x121ADE93 is the startshooting signal: the weapon keeps firing (and its sound loops) until stopshooting.
             * The stop used to go once, 150 ms after the last shot, and only while the puppet was alive, not mounted and
             * firing was on: a host NPC that died or mounted right after a burst left its puppet firing forever (owner:
             * "some bots' fire loops endlessly"). Now it always goes, again at 0.6 s and 2 s. */
            static unsigned char stops[NPC_MAX];
            static DWORD lastfire[NPC_MAX];
            DWORD ft = g_np_firet[j];
            if (ft != lastfire[j]) { lastfire[j] = ft; stops[j] = 0; }
            if (ft && stops[j] < 3 && now - ft >= (stops[j] == 0 ? 150u : stops[j] == 1 ? 600u : 2000u)) {
                typedef void *(__attribute__((thiscall)) *tags_t)(void *pawn);
                typedef void (__attribute__((thiscall)) *ev_t)(void *tags, unsigned ev);
                void *pw = ((np_getcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C)), *tg;
                stops[j]++;
                tg = pw ? ((tags_t)(*(void ***)pw)[0x78 / 4])(pw) : NULL;
                if (tg) ((ev_t)(g_base + 0x29DA10))(tg, 0x45009466u);   /* stopshooting */
            }
        }
        {
            static DWORD statlog;
            if (now - statlog > 10000) {
                int q;
                statlog = now;
                for (q = 0; q < g_np_n; q++) if (g_npf_shown[q] || g_npf_skip[q][0] || g_npf_skip[q][1] || g_npf_skip[q][2] || g_npf_stale[q]) {
                    char dg[260] = "";
                    if (g_npf_skip[q][1]) nms_diag(g_np[q].id, g_np[q].obj, dg, sizeof dg);
                    logf_("npcfire stats %llu: shown %u, bullets %u, skipped far %u, layer0 %u, mounted %u, stale pulls %u%s%s", g_np[q].id, g_npf_shown[q], npf_bul(q), g_npf_skip[q][0], g_npf_skip[q][1], g_npf_skip[q][2], g_npf_stale[q], dg[0] ? "; " : "", dg);
                    g_npf_shown[q] = g_npf_skip[q][0] = g_npf_skip[q][1] = g_npf_skip[q][2] = g_npf_stale[q] = 0;
                }
            }
        }
        m[0x104] = e->s104 | (BYTE)(g_npcfire && g_np_firet[j] && now - g_np_firet[j] < 150); m[0x100] = 1; m[0x11C] = e->s11c; m[0x118] = 1; m[0x110] = e->s110; m[0x10C] = 1;
        if (e->hp >= 0) { *(float *)(m + 0x13C) = e->hp; m[0x134] = 1; }
    }
}

/* ---- the avatar as a second player (RE). The player manager [11645578] (vtable E6CC68): +4 array of players, +8
 * count, +0xC capacity (64). A player is 8 bytes {vtable E6CF9C, view}; the view (vtable E6CF7C, ctor 4FEC50) holds the
 * player's entity handle at +8 (FUN_105d9910) and its camera: +0x18 position, +0x30 near / +0x34 far, +0x38.. fov,
 * +0x58 forward, +0x64 up, +0x70 right, +0x7C pitch, +0x80 roll, +0x84 yaw. AI code asks the manager "the player of
 * this entity id" (FUN_104f3430, 0 if none) and "player #i" (FUN_104f3550; the NPC push handler 973C60 uses #0).
 * plyadd puts the avatar in the list as player #1: that broke the host's mouse look (input runs for every player), so
 * plyfind 1 instead only makes the id lookup answer the fake player. The game does not update the fake view:
 * ply_tick writes the avatar's camera from its memento aim every frame. ---- */
static BYTE *g_ply_p, *g_ply_v;
static int g_ply_on;                 /* the fake player is in the manager's list (plyadd) */
static unsigned long long g_ply_for;
static BYTE **ply_arr(void)
{
    BYTE *mgr = *(BYTE **)(g_base + 0x1645578);
    return mgr && !IsBadReadPtr(mgr, 0x10) && *(unsigned *)(mgr + 8) ? *(BYTE ***)(mgr + 4) : NULL;
}
/* build the fake player {vtable E6CF9C, view copied from ours with the avatar's handle at +8}; 0 without an avatar */
static int ply_prepare(void)
{
    BYTE **arr = ply_arr(), *ao, *v0;
    void *hd = NULL;
    if (g_ply_v && g_ply_for == g_av_id) return 1;
    ao = arr && g_av_id ? entity_obj(g_av_id, &hd) : NULL;
    if (!ao || !hd) return 0;
    v0 = *(BYTE **)(arr[0] + 4);
    if (!g_ply_v) { g_ply_v = (BYTE *)calloc(1, 0x400); g_ply_p = (BYTE *)calloc(1, 16); }
    memcpy(g_ply_v, v0, 0x200);
    *(void **)(g_ply_v + 8) = hd;            /* keeps the reference entity_obj took */
    *(void **)g_ply_p = *(void **)arr[0]; *(BYTE **)(g_ply_p + 4) = g_ply_v;
    g_ply_for = g_av_id;
    logf_("ply: fake player %p (view %p copied from %p) for avatar %llu, holder %p", g_ply_p, g_ply_v, v0, g_av_id, hd);
    return 1;
}
static void ply_add(void)
{
    BYTE *mgr = *(BYTE **)(g_base + 0x1645578), **arr = ply_arr();
    if (g_ply_on) { logf_("plyadd: already in"); return; }
    if (!arr || *(unsigned *)(mgr + 8) != 1) { logf_("plyadd: no player manager or not one player"); return; }
    if (!ply_prepare()) { logf_("plyadd: no avatar"); return; }
    arr[1] = g_ply_p; *(unsigned *)(mgr + 8) = 2; g_ply_on = 1;
    logf_("plyadd: avatar %llu is player #1", g_av_id);
}
static void ply_del(const char *why)
{
    BYTE *mgr = *(BYTE **)(g_base + 0x1645578), **arr = ply_arr();
    if (!g_ply_on) return;
    if (arr && *(unsigned *)(mgr + 8) == 2 && arr[1] == g_ply_p) { *(unsigned *)(mgr + 8) = 1; arr[1] = NULL; }
    g_ply_on = 0;
    logf_("plydel (%s): the avatar is no player any more", why);
}
static void ply_show(void)
{
    BYTE *mgr = *(BYTE **)(g_base + 0x1645578), **arr = ply_arr();
    unsigned i, cnt = arr ? *(unsigned *)(mgr + 8) : 0;
    logf_("plyshow: %u players, fake %p view %p", cnt, g_ply_p, g_ply_v);
    for (i = 0; i < cnt && i < 4; i++) { logf_("player #%u %p view %p", i, arr[i], *(BYTE **)(arr[i] + 4)); hexdump_(*(BYTE **)(arr[i] + 4), 0x90); }
    if (g_ply_v && !g_ply_on) hexdump_(g_ply_v, 0x90);
}
static void ply_tick(void)
{
    void *hd = NULL;
    BYTE *ao, *v;
    float pitch, yaw, sp, cp, sy, cy;
    if (!g_ply_on && !g_plyfind) return;
    if (!g_av_mem || !ply_prepare()) return;
    v = g_ply_v;
    ao = entity_obj(g_av_id, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!ao) return;
    pitch = np_dq(g_av_mem + 0xAC, 360); yaw = np_dq(g_av_mem + 0xC0, 360);
    sp = sinf(pitch); cp = cosf(pitch); sy = sinf(yaw); cy = cosf(yaw);
    *(float *)(v + 0x18) = *(float *)(ao + 0x60); *(float *)(v + 0x1C) = *(float *)(ao + 0x64); *(float *)(v + 0x20) = *(float *)(ao + 0x68) + 1.65f;
    *(float *)(v + 0x58) = -sy * cp; *(float *)(v + 0x5C) = cy * cp; *(float *)(v + 0x60) = sp;
    *(float *)(v + 0x64) = sy * sp;  *(float *)(v + 0x68) = -cy * sp; *(float *)(v + 0x6C) = cp;
    *(float *)(v + 0x70) = cy;       *(float *)(v + 0x74) = sy;       *(float *)(v + 0x78) = 0;
    *(float *)(v + 0x7C) = pitch;    *(float *)(v + 0x80) = 0;        *(float *)(v + 0x84) = yaw;
}
/* who asks the player manager: callers of FUN_104f3430 / FUN_104f3550 are counted (plycallers prints and resets) */
static void *g_pfind_orig, *g_pidx_orig;
static struct { volatile LONG rva, n; } g_pcall[2][128];
static void ply_count(int k, unsigned rva)
{
    int i;
    for (i = 0; i < 128; i++) {
        if (g_pcall[k][i].rva == (LONG)rva) { InterlockedIncrement(&g_pcall[k][i].n); return; }
        if (!g_pcall[k][i].rva && InterlockedCompareExchange(&g_pcall[k][i].rva, (LONG)rva, 0) == 0) { InterlockedIncrement(&g_pcall[k][i].n); return; }
        if (g_pcall[k][i].rva == (LONG)rva) { InterlockedIncrement(&g_pcall[k][i].n); return; }
    }
}
static void *__attribute__((thiscall)) pfind_hook(void *mgr, unsigned lo, unsigned hi)
{
    void *r = ((void *(__attribute__((thiscall)) *)(void *, unsigned, unsigned))g_pfind_orig)(mgr, lo, hi);
    ply_count(0, (unsigned)__builtin_return_address(0) - (unsigned)g_base);
    if (!r && g_plyfind && g_ply_p && g_ply_for == g_av_id && g_av_id && lo == (unsigned)g_av_id && hi == (unsigned)(g_av_id >> 32)) r = g_ply_p;
    return r;
}
/* NPC AI asks for "player #0" in its behaviour conditions (FUN_10a07220, a switch over condition types) and in its
 * event handler (FUN_10973c60: the shove handler pushes player #0 and sends it player_pushed). While one of them runs
 * (the agent kept in a TLS slot), player #0 is whichever of us and the avatar is nearer to that agent. */
static DWORD g_ai_tls = TLS_OUT_OF_INDEXES;
static void *g_cond_orig, *g_aiev_orig;
static volatile LONG g_ai_swaps, g_ai_asks;
static void *volatile g_ai_vt;     /* agent vtable seen in 973C60: only agents with it get a position query */
static void *__attribute__((thiscall)) pidx_hook(void *mgr, void *out, unsigned i)
{
    BYTE *agent;
    ply_count(1, (unsigned)__builtin_return_address(0) - (unsigned)g_base);
    if (i == 0 && g_plyfind && g_ply_v && g_ply_for == g_av_id && g_ai_tls != TLS_OUT_OF_INDEXES &&
        (agent = (BYTE *)TlsGetValue(g_ai_tls)) && g_ai_vt && *(void **)agent == g_ai_vt && *(BYTE **)(g_ply_v + 8)) {
        BYTE **arr = *(BYTE ***)((BYTE *)mgr + 4), *h0, *o0, *ah = *(BYTE **)(g_ply_v + 8), *ao;
        float buf[16] __attribute__((aligned(16))), *ap;
        InterlockedIncrement(&g_ai_asks);
        h0 = arr && arr[0] ? *(BYTE **)(*(BYTE **)(arr[0] + 4) + 8) : NULL;
        o0 = h0 ? *(BYTE **)(h0 + 0xC) : NULL;
        ao = *(BYTE **)(ah + 0xC);
        ap = ((float *(__attribute__((thiscall)) *)(void *, void *))(*(void ***)agent)[0x78 / 4])(agent, buf);
        if (o0 && ao && ap) {
            float d0 = 0, d1 = 0;
            int k;
            for (k = 0; k < 3; k++) {
                d0 += (*(float *)(o0 + 0x60 + 4 * k) - ap[k]) * (*(float *)(o0 + 0x60 + 4 * k) - ap[k]);
                d1 += (*(float *)(ao + 0x60 + 4 * k) - ap[k]) * (*(float *)(ao + 0x60 + 4 * k) - ap[k]);
            }
            if (d1 < d0) {
                *(BYTE **)out = ah; (*(int *)(ah + 8))++;
                InterlockedIncrement(&g_ai_swaps);
                return out;
            }
        }
    }
    return ((void *(__attribute__((thiscall)) *)(void *, void *, unsigned))g_pidx_orig)(mgr, out, i);
}
static int __attribute__((thiscall)) cond_hook(BYTE *self, void *a2, void *a3, void *a4, void *a5, void *a6, void *a7, void *a8)
{
    void *prev = TlsGetValue(g_ai_tls);
    int r;
    {
        static int logged;
        if (!logged && *(BYTE **)(self + 4)) { logged = 1; logf_("ply: condition owner vtable D+%X", **(unsigned **)(self + 4) - (unsigned)g_base); }
    }
    TlsSetValue(g_ai_tls, *(void **)(self + 4));
    r = ((int (__attribute__((thiscall)) *)(void *, void *, void *, void *, void *, void *, void *, void *))g_cond_orig)(self, a2, a3, a4, a5, a6, a7, a8);
    TlsSetValue(g_ai_tls, prev);
    return r;
}
static void __attribute__((thiscall)) aiev_hook(BYTE *agent, void *ev)
{
    void *prev = TlsGetValue(g_ai_tls);
    if (!g_ai_vt) { g_ai_vt = *(void **)agent; logf_("ply: AI agent vtable D+%X", (unsigned)g_ai_vt - (unsigned)g_base); }
    TlsSetValue(g_ai_tls, agent);
    ((void (__attribute__((thiscall)) *)(void *, void *))g_aiev_orig)(agent, ev);
    TlsSetValue(g_ai_tls, prev);
}
static void ply_install(void)
{
    /* 4F3430: sub esp,8; push ebx; push ebp; mov ebp,ecx; mov eax,[ebp+8] (10 bytes)
     * 4F3550: mov eax,[ecx+8]; mov edx,[esp+8]; cmp edx,eax (9 bytes) */
    static const BYTE p1[10] = { 0x83, 0xEC, 0x08, 0x53, 0x55, 0x8B, 0xE9, 0x8B, 0x45, 0x08 };
    static const BYTE p2[9] = { 0x8B, 0x41, 0x08, 0x8B, 0x54, 0x24, 0x08, 0x3B, 0xD0 };
    if (g_pfind_orig) return;
    if (memcmp(g_base + 0x4F3430, p1, sizeof p1) || memcmp(g_base + 0x4F3550, p2, sizeof p2)) { logf_("ply: unexpected bytes, no player hooks"); g_pfind_orig = (void *)1; return; }
    g_pfind_orig = make_detour(g_base + 0x4F3430, 10, (void *)pfind_hook, 1);
    g_pidx_orig = make_detour(g_base + 0x4F3550, 9, (void *)pidx_hook, 1);
    logf_("ply: player lookup hooks on 4F3430 / 4F3550 installed");
    {
        /* A07220: sub esp,2Ch; mov eax,[esp+30h]; mov eax,[eax] (9 bytes); 973C60: sub esp,45Ch; push ebx/ebp/esi/edi (10) */
        static const BYTE c1[9] = { 0x83, 0xEC, 0x2C, 0x8B, 0x44, 0x24, 0x30, 0x8B, 0x00 };
        static const BYTE c2[10] = { 0x81, 0xEC, 0x5C, 0x04, 0x00, 0x00, 0x53, 0x55, 0x56, 0x57 };
        if (memcmp(g_base + 0xA07220, c1, sizeof c1) || memcmp(g_base + 0x973C60, c2, sizeof c2)) { logf_("ply: unexpected bytes, no AI context hooks"); return; }
        g_ai_tls = TlsAlloc();
        g_cond_orig = make_detour(g_base + 0xA07220, 9, (void *)cond_hook, 1);
        g_aiev_orig = make_detour(g_base + 0x973C60, 10, (void *)aiev_hook, 1);
        logf_("ply: AI context hooks on A07220 / 973C60 installed (tls %lu)", g_ai_tls);
    }
}
static void ply_callers(void)
{
    int k, i;
    for (k = 0; k < 2; k++) {
        char line[1200];
        size_t o = 0;
        line[0] = 0;
        for (i = 0; i < 128 && g_pcall[k][i].rva; i++) {
            if (g_pcall[k][i].n && o < 1100) o += snprintf(line + o, sizeof line - o, " %lX:%ld", (unsigned long)g_pcall[k][i].rva, (long)g_pcall[k][i].n);
            g_pcall[k][i].n = 0;
        }
        logf_("plycallers %s:%s", k ? "index" : "find", line);
    }
    logf_("plycallers: AI asked for player #0 %ld times, got the avatar %ld times", (long)g_ai_asks, (long)g_ai_swaps);
    g_ai_asks = g_ai_swaps = 0;
}

/* ---- voice of the avatar (BRK1). Everything an agent says goes through FUN_10a090b0 (ECX = agent+0x5E0; bark id, entity it talks
 * about (one reference is used up), position, variant tag, -1). The game's player never shouts: FUN_10a06c00 refuses its agent
 * [D+1652108]. The avatar is an AI agent, so the host heard the joiner's avatar when a hit landed on it there; the joiner's own
 * avatar had no agent and was silent. Now both have one. Hits on the avatar are only a picture of the fight (the puppets shoot
 * at it too), so its own pain barks are dropped, and it shouts when the other copy says that its player was really hurt.
 * Agent+0x69C is the voice (enumSpecialCharacterType: 18..29 = the twelve mercenaries as buddies). ---- */
#define BRK_MAGIC 0x314B5242u      /* "BRK1" */
#define BARK_HURT 0xF9C164         /* ids of the body-event barks, D+... */
typedef struct { unsigned magic, seq; int type, amount; } BrkPkt;
typedef unsigned (__attribute__((thiscall)) *bark_t)(BYTE *self, DWORD *bark, int *about, float *pos, DWORD *tag, int other);
static bark_t g_bark_orig;
static char g_skin_shown[32];
static int g_voice = 2, g_voicelog, g_brk_replay;      /* voice 0|1|2: off, the other player only, both */
static unsigned g_brk_seq, g_brk_rx, g_brk_n[5];
static const char *voice_look(void);
static const struct { const char *name; int voice; } g_voices[] = {
    { "Andre_Hyppolite", 18 }, { "Flora_Guillen", 19 }, { "Frank_Bilders", 20 }, { "Hakim_Echebbi", 21 }, { "Josip_Idromeno", 22 }, { "Marty_Alencar", 23 },
    { "Michele_Dachss", 24 }, { "Nasreen_Davar", 25 }, { "Paul_Ferenc", 26 }, { "Quarbani_Singh", 27 }, { "Warren_Clyde", 28 }, { "Xianyong_Bai", 29 },
    /* the others have no combat voice of their own */
    { "SoF_Generic", 20 }, { "PoliceOfficer", 18 }, { "CabDriver", 18 }, { "APR_Informant", 26 }, { "XOD_Instructor", 18 }, { "Chief_Gendarme", 18 }, { "Radio_DJ", 18 } };
static BYTE *av_agent(void)
{
    typedef void *(__attribute__((thiscall)) *gc_t)(void *ent, void *key);
    void *h = NULL;
    BYTE *ao, *c, *ag;
    if (!g_av_id || GetTickCount() - g_av_lastspawn < 4000) return NULL;
    ao = entity_obj(g_av_id, &h);
    if (h) (*(int *)((BYTE *)h + 8))--;
    c = ao ? ((gc_t)(g_base + 0x4E2CC0))(ao, (void *)(g_base + 0xFE4090)) : NULL;
    ag = c ? *(BYTE **)(c + 0x14) : NULL;
    return ag && !IsBadReadPtr(ag, 0xA00) && *(void **)(ag + 0x268) ? ag : NULL;
}
static unsigned __attribute__((thiscall)) bark_hook(BYTE *self, DWORD *bark, int *about, float *pos, DWORD *tag, int other)
{
    BYTE *ag = *(BYTE **)(self + 4);
    DWORD id = *bark, tg = tag ? *tag : 0;
    unsigned r;
    int av = ag && g_av_id && ag == av_agent();
    if (g_voice && av && !g_brk_replay && about[2] > 1 &&
        (id == *(DWORD *)(g_base + BARK_HURT) || id == *(DWORD *)(g_base + 0xF9C160) || id == *(DWORD *)(g_base + 0xF9C2EC) || id == *(DWORD *)(g_base + 0xF9C150))) {
        about[2]--;
        return 0;
    }
    r = g_bark_orig(self, bark, about, pos, tag, other);
    if (g_voicelog && ag && (av || g_voicelog > 1)) logf_("voice: %s bark %08x tag %08x type %d -> %d", av ? "avatar" : "npc", id, tg, *(int *)(ag + 0x69C), r & 255);
    return r;
}
/* plays the wound bark on an agent, 1 = the game accepted it */
static int bark_hurt(BYTE *ag, BYTE *ent, int type, const char *look)
{
    DWORD id = *(DWORD *)(g_base + BARK_HURT), tg = *(DWORD *)(g_base + (type == 3 ? 0xF9C95C : 0xF9C98C));   /* by a bullet / anything */
    int v, r, *ctx = ((int *(__cdecl *)(void))(g_base + 0x29B770))();   /* "nobody" */
    float pos[3];
    if (!ctx) return 0;
    for (v = 0; v < (int)(sizeof g_voices / sizeof *g_voices); v++) if (!strcmp(g_voices[v].name, look)) *(int *)(ag + 0x69C) = g_voices[v].voice;
    memcpy(pos, ent + 0x60, 12);
    ctx[2]++;
    g_brk_replay = 1;
    r = g_bark_orig(ag + 0x5E0, &id, ctx, pos, &tg, -1) & 255;
    g_brk_replay = 0;
    return r;
}
/* FUN_10a06c00 "may this agent say that now": no for the player's own agent; yes while we play our own shout (voice 2) */
static int (__attribute__((thiscall)) *g_may_orig)(BYTE *self, DWORD *bark);
static int g_own_bark;
static DWORD g_own_at;   /* our shout is playing since */
static int __attribute__((thiscall)) may_hook(BYTE *self, DWORD *bark)
{
    if (g_own_bark && *(BYTE **)(self + 4) == *(BYTE **)(g_base + 0x1652108)) return 1;
    return g_may_orig(self, bark);
}
/* our player took damage (called for every stim that gets through to it): the peer's avatar of us shouts, and we hear ourselves */
static void voice_hurt(int type, int amount)
{
    static DWORD last;
    DWORD now = GetTickCount();
    BrkPkt k = { BRK_MAGIC, g_brk_seq + 1, type, amount };
    BYTE *ag = *(BYTE **)(g_base + 0x1652108), *po;
    void *h = NULL;
    if (!g_voice || !g_ns || g_ns == INVALID_SOCKET || now - last < 300) return;   /* the game itself leaves seconds between two shouts */
    last = now; g_brk_seq++; g_brk_n[0]++;
    sendto(g_ns, (char *)&k, sizeof k, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    if (g_voice < 2 || !g_bark_orig || !g_may_orig || !ag || IsBadReadPtr(ag, 0xA00) || !(po = entity_obj(g_net_id, &h))) return;
    if (h) (*(int *)((BYTE *)h + 8))--;
    {
        int was = *(int *)(ag + 0x69C), r;   /* 1 = the player: no combat shouts recorded, so the voice of our look for this call */
        g_own_bark = 1;
        r = bark_hurt(ag, po, type, voice_look());
        g_own_bark = 0;
        *(int *)(ag + 0x69C) = was;
        g_brk_n[4] += r;
        if (r) g_own_at = now | 1;
        if (g_voicelog) logf_("voice: we are hurt (type %d, amount %d), our own voice %s (agent had %d, parts %p %p) -> %s", type, amount, voice_look(), was, *(void **)(ag + 0x5E8), *(void **)(ag + 0x5EC), r ? "shouts" : "no");
    }
}
static void brk_rx(const BrkPkt *k)
{
    BYTE *ag, *ao;
    int r;
    void *h = NULL;
    if (!g_voice || !g_bark_orig || k->seq == g_brk_rx) return;
    g_brk_rx = k->seq; g_brk_n[1]++;
    if (!(ag = av_agent())) { if (g_voicelog) logf_("voice: the peer is hurt, but the avatar has no agent"); return; }
    ao = entity_obj(g_av_id, &h);
    if (h) (*(int *)((BYTE *)h + 8))--;
    if (!ao) return;
    r = bark_hurt(ag, ao, k->type, g_skin_shown);
    g_brk_n[r ? 2 : 3]++;
    if (g_voicelog) logf_("voice: the peer is hurt (type %d, amount %d): avatar %s, voice %d -> %s", k->type, k->amount, g_skin_shown, *(int *)(ag + 0x69C), r ? "shouts" : "no");
}
static void voice_tick(DWORD now)
{
    static DWORD last;
    static const BYTE pro[6] = { 0x81, 0xEC, 0x34, 0x05, 0x00, 0x00 };
    if (!g_bark_orig && g_ns) {
        if (memcmp(g_base + 0xA090B0, pro, 6)) { if (g_voice) logf_("voice: unexpected code at A090B0, off"); g_voice = 0; return; }
        g_bark_orig = (bark_t)make_detour(g_base + 0xA090B0, 6, (void *)bark_hook, 1);
        logf_("voice: hook on A090B0 installed");
        {
            /* sub esp,0Ch; push esi; mov esi,[D+1652108] (absolute address: moves with the trampoline unchanged) */
            BYTE p2[10] = { 0x83, 0xEC, 0x0C, 0x56, 0x8B, 0x35 };
            *(DWORD *)(p2 + 6) = (DWORD)g_base + 0x1652108;
            if (memcmp(g_base + 0xA06C00, p2, 10)) logf_("voice: unexpected code at A06C00, we do not hear ourselves");
            else g_may_orig = (void *)make_detour(g_base + 0xA06C00, 10, (void *)may_hook, 1);
        }
    }
    if (g_may_orig && g_own_at) {
        /* the game runs the bark part (FUN_10a08ce0: notices the end of the sound) only for NPC agents, so our first shout was
         * the last one; run it for our agent while a shout of ours is playing */
        static DWORD t;
        BYTE *ag = *(BYTE **)(g_base + 0x1652108), *b = ag ? ag + 0x5E0 : NULL;
        float dt = now - t < 500 ? (now - t) * 0.001f : 0.016f;
        if (!b || IsBadReadPtr(b, 0x80)) g_own_at = 0;
        else if (now != t) {
            t = now;
            ((void (__attribute__((thiscall)) *)(BYTE *, float))(g_base + 0xA08CE0))(b, dt);
            if (*(int *)(b + 0x50) == *(int *)(g_base + 0xE82B18)) { if (g_voicelog) logf_("voice: our shout ended after %u ms", now - g_own_at); g_own_at = 0; }
        }
    }
    if (now - last > 10000) {
        if (g_brk_n[0] + g_brk_n[1]) logf_("voice: %u wounds sent, %u received: %u shouts, %u times quiet (the game leaves time between shouts); own shouts %u", g_brk_n[0], g_brk_n[1], g_brk_n[2], g_brk_n[3], g_brk_n[4]);
        memset(g_brk_n, 0, sizeof g_brk_n); last = now;
    }
}

/* ---- looks of the avatar (SKN1). Each copy tells the other whom it looks like, and the avatar is spawned from coop.Av_<name>
 * (host with avai 1: coop.AvAI_<name>), made by tools/make_avatar_skins.py. The name: `skin <name>` or coop_skin.txt next to the
 * probe, else our own character. The joiner plays from the host's save and has the host's character: then it takes somebody who
 * is nobody's buddy, by chance, and keeps that one (coop_skin.txt). ---- */
#define SKN_MAGIC 0x314E4B53u      /* "SKN1" */
typedef struct { unsigned magic; char name[32]; } SknPkt;
static const char *const g_skin_strangers[] = { "SoF_Generic", "PoliceOfficer", "CabDriver", "APR_Informant", "XOD_Instructor", "Chief_Gendarme", "Radio_DJ" };
static char g_skin[32], g_skin_own[32], g_peer_skin[32], g_skin_bad[32];
static int g_skin_read;
static const char *voice_look(void) { return g_skin[0] ? g_skin : g_skin_own; }
static DWORD g_skin_t, g_skin_wait;
static int skin_ok(const char *n)
{
    return n[0] && strlen(n) < 32 && strspn(n, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_0123456789") == strlen(n);
}
/* coop_skin.txt: "<name>" is the look for any game, "<host steamid> <name>" the one picked in the menu for that host's game */
static char g_skin_world[24];                  /* the host whose game we joined (start-coop's "@world" line), or empty */
static void skin_file(int wr)
{
    char path[MAX_PATH], text[2048] = "", ln[128], a[64], b[64], any[32] = "", here[32] = "";
    FILE *f;
    int n;
    strcpy(path, g_natpath); strcpy(strrchr(path, '\\') + 1, "coop_skin.txt");
    if ((f = fopen(path, "rb"))) {
        while (fgets(ln, sizeof ln, f)) {
            n = sscanf(ln, "%63s %63s", a, b);
            if (n == 1 && skin_ok(a)) strcpy(any, a);
            else if (n == 2 && skin_ok(b) && !strcmp(a, g_skin_world)) strcpy(here, b);
            else if (n != 2 || !skin_ok(b)) continue;
            /* kept when writing: every line but the one being replaced */
            if ((n == 1 ? g_skin_world[0] != 0 : strcmp(a, g_skin_world) != 0) && strlen(text) + strlen(ln) + 64 < sizeof text)
                snprintf(text + strlen(text), sizeof text - strlen(text), n == 1 ? "%s\r\n" : "%s %s\r\n", a, b);
        }
        fclose(f);
    }
    if (!wr) {
        strcpy(g_skin, g_skin_world[0] && here[0] ? here : any);
        logf_("skin: %s (coop_skin.txt%s%s)", g_skin[0] ? g_skin : "none chosen", g_skin_world[0] ? ", host " : "", g_skin_world);
        return;
    }
    if (!(f = fopen(path, "wb"))) return;
    fputs(text, f);
    if (g_skin[0]) fprintf(f, g_skin_world[0] ? "%s %s\r\n" : "%s%s\r\n", g_skin_world, g_skin);
    fclose(f);
}
static void skin_set(const char *n)            /* "own" = our character again */
{
    if (!strcmp(n, "own")) g_skin[0] = 0;
    else if (skin_ok(n)) strcpy(g_skin, n);
    else { logf_("skin: bad name"); return; }
    g_skin_read = 1; g_skin_t = 0;
    skin_file(1);
    logf_("skin: %s", g_skin[0] ? g_skin : "our own character");
}
static void skin_rx(const SknPkt *k)
{
    char n[32];
    memcpy(n, k->name, 32); n[31] = 0;
    if (!skin_ok(n) || !strcmp(n, g_peer_skin)) return;
    strcpy(g_peer_skin, n);
    logf_("skin: the other player looks like %s", n);
}
static void skin_tick(DWORD now)
{
    SknPkt k;
    if (!g_ns || !player_ready(g_net_id) || now - g_skin_t < 1000) return;
    g_skin_t = now;
    if (!g_skin_read) { g_skin_read = 1; skin_file(0); }
    if (!g_skin_own[0]) {
        char out[96], *d;
        lua_eval("__out = tostring(GetEntityName(GetLocalPlayerId()))", out, sizeof out);
        d = strrchr(out, '.'); d = d ? d + 1 : out;
        strcpy(g_skin_own, !strcmp(d, "PawnPlayer") || !skin_ok(d) ? "Warren_Clyde" : d);     /* the plain archetype is Warren */
        logf_("skin: our character is %s (%s)", g_skin_own, out);
    }
    if (g_npc_role == 2 && !strcmp(g_skin[0] ? g_skin : g_skin_own, g_peer_skin)) {     /* no twins */
        LARGE_INTEGER q;
        QueryPerformanceCounter(&q);
        strcpy(g_skin, g_skin_strangers[(unsigned)(q.QuadPart >> 4) % (sizeof g_skin_strangers / sizeof *g_skin_strangers)]);
        skin_file(1);
        logf_("skin: the host is %s too, so we look like %s", g_peer_skin, g_skin);
    }
    memset(&k, 0, sizeof k);
    k.magic = SKN_MAGIC; strcpy(k.name, g_skin[0] ? g_skin : g_skin_own);
    sendto(g_ns, (char *)&k, sizeof k, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    if (g_av_id && g_av_np && strcmp(g_peer_skin, g_skin_shown) && strcmp(g_peer_skin, g_skin_bad)) {
        logf_("skin: avatar %s -> %s", g_skin_shown[0] ? g_skin_shown : "(default)", g_peer_skin);
        av_remove();
    }
}
/* 0: no such look here (no patch) */
static unsigned long long skin_spawn(float x, float y, float z, int ai)
{
    char code[256], out[64];
    unsigned long long id;
    if (!g_peer_skin[0] || !strcmp(g_peer_skin, g_skin_bad)) return 0;
    snprintf(code, sizeof code, "__out = tostring(SpawnEntityFromArchetype('coop.Av%s_%s', %.3f, %.3f, %.3f, 0, 0, 0))", ai ? "AI" : "", g_peer_skin, x, y, z);
    lua_eval(code, out, sizeof out);
    id = strtoull(out, NULL, 10);
    if (id == 0 || id == ~0ULL) { logf_("skin: no archetype coop.Av%s_%s here (%s), default look", ai ? "AI" : "", g_peer_skin, out); strcpy(g_skin_bad, g_peer_skin); return 0; }
    strcpy(g_skin_shown, g_peer_skin);
    return id;
}

/* beside <archetype> <right> <back>: spawns one next to the avatar, seen from our player (to compare looks in the same light) */
static void beside_cmd(const char *arch, float right, float back)
{
    void *h1 = NULL, *h2 = NULL;
    BYTE *po = entity_obj(g_net_id, &h1), *ao = g_av_id ? entity_obj(g_av_id, &h2) : NULL;
    float dx, dy, d;
    char code[256], res[64];
    if (h1) (*(int *)((BYTE *)h1 + 8))--;
    if (h2) (*(int *)((BYTE *)h2 + 8))--;
    if (!po || !ao) { logf_("beside: no avatar"); return; }
    dx = *(float *)(ao + 0x60) - *(float *)(po + 0x60); dy = *(float *)(ao + 0x64) - *(float *)(po + 0x64); d = sqrtf(dx * dx + dy * dy) + 1e-3f;
    dx /= d; dy /= d;
    snprintf(code, sizeof code, "__out = tostring(SpawnEntityFromArchetype('%s', %.3f, %.3f, %.3f, 0, 0, %.1f))", arch, *(float *)(ao + 0x60) + dy * right + dx * back,
             *(float *)(ao + 0x64) - dx * right + dy * back, *(float *)(ao + 0x68) + 0.1f, atan2f(dx, -dy) * 57.29578f);
    lua_eval(code, res, sizeof res);
    logf_("beside: %s -> %s (we are %.2f m from the avatar)", code, res, d);
}

static void av_tick(DWORD now)
{
    av_init_ptr();
    if (g_peer_named && (g_peer_bye || (g_net_rx && now - g_net_lastrx > AV_SILENT_MS))) {
        notice_player(g_peer_nick, L"отключился");
        g_peer_named = 0;
    }
    /* the peer left (BYE1) or has been silent (crash, lost link): its avatar leaves the world too */
    if (g_av_id && (g_peer_bye || (g_net_rx && now - g_net_lastrx > AV_SILENT_MS))) {
        logf_("avatar: the peer %s - removing its avatar", g_peer_bye ? "left" : "is silent");
        av_remove();
    }
    if (g_peer_bye) {
        if ((int)(g_net_lastrx - g_bye_at) < 2000) return;   /* packets of a new session, not the last ones before the bye */
        g_peer_bye = 0;
    }
    if (g_net_rx == 0 || now - g_net_lastrx > 3000) return;
    if (!g_av_id) {
        char code[256], out[64];
        unsigned long long id;
        if (now - g_av_lastspawn < 3000) return;
        /* the joiner loads the host's save and stands where the host stood: an avatar spawned there overlapped a player,
         * and the game pushed that player out to a safe spot far away. The joiner spawns the avatar only after its own
         * placement next to the host; the host only once the peer is more than 1.5 m from its player. */
        if (g_npc_role == 2 && !g_join_tp) return;
        {
            void *hd = NULL;
            BYTE *me = entity_obj(g_net_id, &hd);
            float dx, dy;
            if (hd) (*(int *)((BYTE *)hd + 8))--;
            if (me) {
                dx = g_remote.pos[0] - *(float *)(me + 0x60); dy = g_remote.pos[1] - *(float *)(me + 0x64);
                if (dx * dx + dy * dy < 1.5f * 1.5f && g_dn_state != 3) return;
            }
        }
        if (!g_peer_skin[0]) { if (!g_skin_wait) g_skin_wait = now | 1; if ((int)(now - g_skin_wait) < 2500) return; }   /* an older probe sends none */
        g_av_lastspawn = now;
        if (g_av_np && strstr(g_av_arch, "PawnPlayerNetwork")) {
            int ai = (g_avai && g_npc_role == 1) || (g_voice && g_npc_role == 2);   /* joiner: only an AI agent can talk */
            g_skin_shown[0] = 0;
            id = skin_spawn(g_remote.pos[0] + g_av_off[0], g_remote.pos[1] + g_av_off[1], g_remote.pos[2] + 1.0f, ai);
            if (id) {
                g_av_id = id;
                logf_("avatar spawned%s: %llu, look %s", ai ? " with AI component" : "", id, g_skin_shown);
                snprintf(code, sizeof code, "CDominoManager_GetInstance():SendRegisteredEventToEntity('%llu', 'CFCXCountersComponent_SetInvincible') __out = 'ok'", id);
                lua_eval(code, out, sizeof out);
                return;
            }
        }
        if (g_av_np && g_avai && g_npc_role == 1 && !g_avai_missing && strstr(g_av_arch, "PawnPlayerNetwork")) {
            /* host: coop.PawnPlayerAI = PawnPlayerNetwork + the player's CFCXAIComponent, so that the NPC AI can perceive the avatar */
            snprintf(code, sizeof code, "__out = tostring(SpawnEntityFromArchetype('coop.PawnPlayerAI', %.3f, %.3f, %.3f, 0, 0, 0))",
                     g_remote.pos[0] + g_av_off[0], g_remote.pos[1] + g_av_off[1], g_remote.pos[2] + 1.0f);
            lua_eval(code, out, sizeof out);
            id = strtoull(out, NULL, 10);
            if (id == 0 || id == 0xFFFFFFFFFFFFFFFFull) { logf_("avatar: no archetype coop.PawnPlayerAI (%s): patch missing, NPCs will not see the avatar", out); g_avai_missing = 1; }
            else { g_av_id = id; logf_("avatar spawned with AI component: %llu", id);
                snprintf(code, sizeof code, "CDominoManager_GetInstance():SendRegisteredEventToEntity('%llu', 'CFCXCountersComponent_SetInvincible') __out = 'ok'", id);
                lua_eval(code, out, sizeof out);
                logf_("avatar set invincible: status %s", out);
                return; }
        }
        if (g_av_np)
            snprintf(code, sizeof code, "__out = tostring(SpawnEntityFromArchetype('%s', %.3f, %.3f, %.3f, 0, 0, 0))",
                     g_av_arch, g_remote.pos[0] + g_av_off[0], g_remote.pos[1] + g_av_off[1], g_remote.pos[2] + 1.0f);
        else
            snprintf(code, sizeof code, "__out = tostring(SpawnEntityFromArchetype(GetEntityName(GetLocalPlayerId()), %.3f, %.3f, %.3f, 0, 0, 0))",
                     g_remote.pos[0], g_remote.pos[1], g_remote.pos[2]);
        lua_eval(code, out, sizeof out);
        id = strtoull(out, NULL, 10);
        if (id == 0 || id == 0xFFFFFFFFFFFFFFFFull) { logf_("avatar spawn failed: %s", out); return; }
        g_av_id = id;
        logf_("avatar spawned: %llu", id);
        snprintf(code, sizeof code, "CDominoManager_GetInstance():SendRegisteredEventToEntity('%llu', 'CFCXCountersComponent_SetInvincible') __out = 'ok'", id);
        lua_eval(code, out, sizeof out);
        logf_("avatar set invincible: status %s", out);
        return;
    }
    {
        static DWORD gone;
        void *hd = NULL;
        BYTE *o = entity_obj(g_av_id, &hd);
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (o) gone = 0;
        else if (!gone) gone = now | 1;
        else if (now - gone > 1500 && now - g_av_lastspawn > 5000) {
            logf_("avatar %llu is gone from the world (a load?), a new one will be spawned", g_av_id);
            g_av_gone_at = now;
            gone = 0;
            av_forget();
            return;
        }
    }
    {
        /* the avatar walks (NetPlayer), it can't follow a teleport: the host spawned it where the joiner stood after
         * loading the save, the joiner was then moved next to the host (~150 m) and the avatar stayed at the old spot
         * (two-PC test 2026-11-02). More than 30 m from the peer for 2 s: spawn it again where the peer is. */
        static DWORD far_since;
        void *hd = NULL;
        BYTE *o = entity_obj(g_av_id, &hd);
        float dx = 0, dy = 0;
        if (o) { dx = g_remote.pos[0] + g_av_off[0] - *(float *)(o + 0x60); dy = g_remote.pos[1] + g_av_off[1] - *(float *)(o + 0x64); }
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (!o || g_av_fake || dx * dx + dy * dy < 30.0f * 30.0f) far_since = 0;
        else if (!far_since) far_since = now | 1;
        else if (now - far_since > 2000 && now - g_av_lastspawn > 5000) {
            logf_("avatar %llu is %.0f m from the peer (a teleport?): spawning it again there", g_av_id, sqrtf(dx * dx + dy * dy));
            far_since = 0;
            av_remove();
            return;
        }
    }
    if (g_av_np) {
        /* give the new entity a moment to finish spawning, then set it up once */
        if (!g_av_mem) {
            if (now - g_av_lastspawn < 4000 || g_av_npstate) return;
            g_av_npstate = 1;
            g_av_mem = np_setup(g_av_id);
            if (!g_av_mem) logf_("avatar np: setup failed");
            return;
        }
        np_tick(now);
        ply_tick();
        /* the peer changed the weapon in its hands: give the avatar the same one (a failed try is retried after 2 s) */
        if (strcmp(g_rx_weap, g_av_weap) && now - g_av_weap_try > 2000 && (!g_rx_weap[0] || !dn_busy(now))) {
            g_av_weap_try = now;
            if (g_av_mapcomp) av_compass(0);   /* the map goes away: remove its GPS */
            /* empty hands, or a stationary gun (weapons.MountedWeapons.*, given as a hand weapon it hung at the avatar's
             * side): holster; using the mounted gun itself is not replicated yet */
            if (!g_rx_weap[0] || !strncmp(g_rx_weap, "weapons.MountedWeapons.", 23)) {
                void *hd = NULL;
                BYTE *ao = entity_obj(g_av_id, &hd);
                if (hd) (*(int *)((BYTE *)hd + 8))--;
                if (ao) pawn_holster(ao);
                logf_("avweapon: peer holds '%s' -> avatar holsters", g_rx_weap);
                strcpy(g_av_weap, g_rx_weap);
                g_av_weap_try = 0;
            }
            else if (av_select_cached(g_rx_weap)) { strcpy(g_av_weap, g_rx_weap); g_av_weap_try = 0; }
            else if (av_give_weapon(g_rx_weap)) {
                strcpy(g_av_weap, g_rx_weap); g_av_weap_try = 0;
                if (g_last_wid) av_cache_weapon(g_rx_weap, g_last_wid);
                if (!strcmp(g_rx_weap, "gadgets.Equipped.Map")) { g_av_mapcomp = g_last_gadget; av_compass(1); }
            }
        }
        return;
    }
    if (!av_valid()) {
        if (!g_body) return;  /* need our own body first, so it can be excluded */
        if (now - g_av_lastfind < 1000) return;
        g_av_lastfind = now;
        if (find_body(g_av_id, &g_av_body, &g_av_mat, g_body)) { g_av_have = 0; logf_("avatar body bound: %p (local body %p)", g_av_body, g_body); }
        return;
    }
    {
        float *cur = g_av_cur, *tg = g_remote.pos;
        float d = fabsf(tg[0] - cur[0]) + fabsf(tg[1] - cur[1]) + fabsf(tg[2] - cur[2]);
        if (!g_av_have || d > 6.0f) { memcpy(cur, tg, sizeof g_av_cur); g_av_have = 1; }
        else { cur[0] += (tg[0] - cur[0]) * 0.25f; cur[1] += (tg[1] - cur[1]) * 0.25f; cur[2] += (tg[2] - cur[2]) * 0.25f; }
        *(float *)(g_av_mat + 0x30) = cur[0]; *(float *)(g_av_mat + 0x34) = cur[1]; *(float *)(g_av_mat + 0x38) = cur[2];
    }
    /* heading: the body capsule never rotates and the avatar has no controller, so the entity matrix
     * keeps whatever rotation is written into it (yaw only, rows (d0,d1,0) (-d1,d0,0) (0,0,1),
     * the same layout as the player's) */
    {
        float dx = g_remote.dir[0], dy = g_remote.dir[1], n = sqrtf(dx * dx + dy * dy);
        void *holder = NULL;
        BYTE *obj;
        if (n < 0.5f) return;
        dx /= n; dy /= n;
        if (!g_av_have || g_av_dir[0] * dx + g_av_dir[1] * dy < -0.9f) { g_av_dir[0] = dx; g_av_dir[1] = dy; }
        else {
            g_av_dir[0] += (dx - g_av_dir[0]) * 0.25f; g_av_dir[1] += (dy - g_av_dir[1]) * 0.25f;
            n = sqrtf(g_av_dir[0] * g_av_dir[0] + g_av_dir[1] * g_av_dir[1]);
            if (n < 1e-3f) { g_av_dir[0] = dx; g_av_dir[1] = dy; } else { g_av_dir[0] /= n; g_av_dir[1] /= n; }
        }
        obj = entity_obj(g_av_id, &holder);
        if (obj && !IsBadWritePtr(obj + 0x30, 0x30)) {
            float *r = (float *)(obj + 0x30);
            r[0] = g_av_dir[0]; r[1] = g_av_dir[1]; r[2] = 0;
            r[4] = -g_av_dir[1]; r[5] = g_av_dir[0]; r[6] = 0;
            r[8] = 0; r[9] = 0; r[10] = 1;
        }
        if (holder) (*(int *)((BYTE *)holder + 8))--;
    }
}

/* dumpd: an NPC's animation graph variables, to see which of them carry the idle actions (flask, food, holstered
 * weapon). The setters (FUN_1051f460 bool, FUN_1051f480 / FUN_1051f4a0 float / int, FUN_10520a20 wrapped angle) all
 * write *(anim component (key FDF190) + 0x1C) + 0x10 + index * 4; FUN_100ac190 sets indices up to 0x66. The block is
 * logged once (with its 16-byte header), then the variables that changed, twice a second. The pawn's desired-state
 * block (pawn +0x140) of an AI NPC did not change at all in 90 s, and its base beautifier (vtable E0F010) has empty
 * update methods: idle actions do not come through the beautifiers. */
#define DD_N 160
static void dumpd_tick(DWORD now)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    static DWORD last;
    static unsigned prev[DD_N + 4];
    static unsigned long long previd;
    void *hd = NULL;
    BYTE *obj, *ac, *vb;
    unsigned cur[DD_N + 4];
    int k, n = 0;
    char line[900];
    if (!g_dd_id || (int)(now - g_dd_until) > 0 || now - last < 500) return;
    last = now;
    obj = entity_obj(g_dd_id, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (obj) {
        /* facing: the entity's matrix rows before the position (+0x60) against the yaw/pitch pairs the host encodes */
        float *mx = (float *)(obj + 0x30);
        int i;
        for (i = 0; i < g_nh_n && g_nh[i].id != g_dd_id; i++) ;
        logf_("dumpd facing: rows (%.2f %.2f %.2f %.2f) (%.2f %.2f %.2f %.2f) (%.2f %.2f %.2f %.2f) pos (%.1f %.1f %.1f)%s", mx[0], mx[1], mx[2], mx[3],
              mx[4], mx[5], mx[6], mx[7], mx[8], mx[9], mx[10], mx[11], mx[12], mx[13], mx[14], i < g_nh_n ? "" : " (not a host NPC)");
        if (i < g_nh_n && g_nh[i].mem)
            logf_("dumpd facing: encoded aim (%.3f %.3f | %.3f %.3f)", np_dq(g_nh[i].mem + 0xAC, 360), np_dq(g_nh[i].mem + 0xC0, 360),
                  np_dq(g_nh[i].mem + 0xD4, 360), np_dq(g_nh[i].mem + 0xE8, 360));
    }
    if (!obj || !(ac = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDF190))) || IsBadReadPtr(ac + 0x1C, 4)) return;
    vb = *(BYTE **)(ac + 0x1C);
    if (!vb || !safe_read(vb, cur, sizeof cur)) return;
    if (previd != g_dd_id) {
        logf_("dumpd %llu: anim component %p, variables at %p, header %08x %08x %08x %08x", g_dd_id, ac, vb, cur[0], cur[1], cur[2], cur[3]);
        for (k = 0; k < DD_N; k += 10) {
            int o = snprintf(line, sizeof line, "dumpd v%02x:", k), j;
            for (j = 0; j < 10 && k + j < DD_N; j++) o += snprintf(line + o, sizeof line - o, " %08x", cur[4 + k + j]);
            logf_("%s", line);
        }
        previd = g_dd_id;
    } else {
        int o = snprintf(line, sizeof line, "dumpd %lu:", now);
        for (k = 0; k < DD_N && o < (int)sizeof line - 24; k++)
            if (cur[4 + k] != prev[4 + k]) { o += snprintf(line + o, sizeof line - o, " v%02x=%08x", k, cur[4 + k]); n++; }
        if (n) logf_("%s", line);
    }
    memcpy(prev, cur, sizeof prev);
}

/* the player is really in the world: entity and pawn exist at a real position (both exist at 0,0,0 while the load
 * screen is up) and have for 3 s. Encoding the own player earlier crashed in the ThirdParty encoder (Dunia+0x493bb0,
 * null +0x2C) - after netstart from coop_auto.txt 3 s in, and from start-coop.ps1 1 s after the player id answered. */
static int player_ready(unsigned long long me)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    static DWORD since;
    static unsigned long long who;
    void *hd = NULL;
    BYTE *obj;
    if (!me) return 0;
    if (me != who) { who = me; since = 0; }
    obj = entity_obj(me, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!obj || !((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE39C)) ||
        (*(float *)(obj + 0x60) == 0.0f && *(float *)(obj + 0x64) == 0.0f)) { since = 0; return 0; }
    if (!since) since = GetTickCount() | 1;
    return GetTickCount() - since >= 3000;   /* was 12 s; the encoder calls are guarded now (enc_safe) */
}
/* ---- reload together (RLD1) ----
 * A game over or a load on the host rolls its world back to a save, and the joiner stayed in the old one (NPCs no
 * longer matched). The host sends the save's file name, size and CRC-32 for 6 s after it read it; a joiner holding the
 * same file writes coop_reload.txt (the file name) next to the game and ends its process. start-coop.ps1 sees the file,
 * makes that save the newest and starts the game again, so it loads the host's save and connects as at the first
 * join. A joiner without the same file only logs it (sending the save over the link is not done yet). */
/* BYE1: our game is closing (quit, or ending for a reload): the peer removes our avatar at once. Without it (a crash,
 * a lost link) the avatar goes after AV_SILENT_MS without packets; packets coming back spawn it again. */
#define BYE_MAGIC 0x31455942u
/* NAM1 + UTF-8 Steam name: sent by the relay to its own game every 3 s while the peer is up. The first one of a session
 * shows "Игрок <name> подключается"; a bye or silence then shows "Игрок <name> отключился". */
#define NAM_MAGIC 0x314D414Eu
static void bye_send(void)
{
    unsigned m[4] = { BYE_MAGIC, 0, 0, 0 };
    int i;
    if (g_ns == INVALID_SOCKET) return;
    for (i = 0; i < 3; i++) sendto(g_ns, (char *)m, sizeof m, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    logf_("bye: told the peer we are leaving");
}
#define RLD_MAGIC 0x31444C52u
typedef struct { unsigned magic, seq, size, crc; char name[64]; } RldPkt;
static int file_crc(const wchar_t *path, unsigned *size, unsigned *crc)
{
    static unsigned tab[256];
    BYTE buf[65536];
    DWORD got;
    unsigned c = 0xFFFFFFFFu, n = 0, i, k;
    HANDLE f = CreateFileW(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    if (!tab[1]) for (i = 0; i < 256; i++) { unsigned r = i; for (k = 0; k < 8; k++) r = (r >> 1) ^ (0xEDB88320u & (0u - (r & 1))); tab[i] = r; }
    while (ReadFile(f, buf, sizeof buf, &got, NULL) && got) { for (i = 0; i < got; i++) c = tab[(c ^ buf[i]) & 0xFF] ^ (c >> 8); n += got; }
    CloseHandle(f);
    *size = n; *crc = ~c;
    return 1;
}
static void rld_host_tick(DWORD now)
{
    static LONG seen = -1;
    static DWORD since, last, read_at;
    static unsigned sent;
    static RldPkt pk;
    if (g_npc_role != 1 || g_ns == INVALID_SOCKET || g_net_rx == 0) return;
    if (seen < 0) { seen = g_sav_loads; return; }
    /* a save read alone can be the menu's save list; it counts as a load once the world was rebuilt as well (our
     * avatar vanished) within 60 s */
    if (g_sav_loads != seen && !read_at) read_at = now | 1;
    if (read_at && (int)(now - read_at) > 60000) { read_at = 0; seen = g_sav_loads; }   /* signed: read_at is now | 1 */
    if ((read_at && g_av_gone_at && (int)(g_av_gone_at - read_at) >= -1) || g_rld_force) {
        read_at = 0; g_rld_force = 0;
        const wchar_t *b = wcsrchr(g_sav_last, L'\\');
        seen = g_sav_loads; since = now | 1;
        memset(&pk, 0, sizeof pk);
        pk.magic = RLD_MAGIC; pk.seq = now | 1;   /* unique per load: the joiner ignores a number it has handled */
        WideCharToMultiByte(CP_ACP, 0, b ? b + 1 : g_sav_last, -1, pk.name, sizeof pk.name - 1, NULL, NULL);
        logf_("reload: we loaded %s - the joiner reloads it too", pk.name);
    }
    if (!since) return;
    if ((int)(now - since) > 6000) { since = 0; logf_("reload: %u message(s) sent (%s, %u bytes, crc %08x)", sent, pk.name, pk.size, pk.crc); sent = 0; return; }
    if ((int)(now - since) < 1000 || now - last < 500) return;   /* let the game finish reading the file */
    last = now;
    if (!pk.size && !file_crc(g_sav_last, &pk.size, &pk.crc)) { logf_("reload: cannot read %ls", g_sav_last); since = 0; return; }
    if (sendto(g_ns, (char *)&pk, sizeof pk, 0, (struct sockaddr *)&g_peer, sizeof g_peer) == sizeof pk) sent++;
    else logf_("reload: send failed (%d)", WSAGetLastError());
}
static void rld_rx(const RldPkt *pk)
{
    static unsigned done;
    wchar_t path[MAX_PATH], *b;
    unsigned size, crc;
    char flag[MAX_PATH];
    FILE *f;
    if (pk->seq != done) logf_("reload: message %u from the host: %.63s (role %d, our last save %ls)", pk->seq, pk->name, g_npc_role, g_sav_last);
    if (g_npc_role != 2 || pk->seq == done || !g_sav_last[0] || memchr(pk->name, 0, sizeof pk->name) == NULL ||
        strchr(pk->name, '\\') || strchr(pk->name, '/') || strstr(pk->name, "..")) return;
    done = pk->seq;
    wcscpy(path, g_sav_last);
    b = wcsrchr(path, L'\\');
    if (!b) return;
    MultiByteToWideChar(CP_ACP, 0, pk->name, -1, b + 1, MAX_PATH - (int)(b + 1 - path));
    if (!file_crc(path, &size, &crc) || size != pk->size || crc != pk->crc) {
        logf_("reload: the host loaded %s (%u bytes, crc %08x), ours is %s - not following", pk->name, pk->size, pk->crc,
              GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES ? "missing" : "different");
        return;
    }
    strcpy(flag, g_cmdpath);
    strcpy(strrchr(flag, '\\') + 1, "coop_reload.txt");
    if (!(f = fopen(flag, "w"))) { logf_("reload: cannot write %s", flag); return; }
    fprintf(f, "%s\n", pk->name);
    fclose(f);
    logf_("reload: the host loaded %s, ours matches (crc %08x): ending the game, start-coop restarts it with that save", pk->name, crc);
    g_quitting = 1;
    bye_send();
    TerminateProcess(GetCurrentProcess(), 0);
}
/* ---- the peer on our map ----
 * The map gadget's UseStrategy object (vtable RVA E99EC0, settings FUN_106f28f0) spawns the player arrow from
 * archPlayerMarker (+0x80, gadgets.ObjectiveIcons.PlayerPosition) as a child of the map model (+0x38) and keeps its
 * handle at +0x110. Every frame its method vf+0x10 (FUN_106f4d30 -> FUN_106f49d0 -> FUN_106ee040) turns the player's
 * world position into a point on the model with FUN_106ed0b0(this, region +0x114, &ref, &world, &out, &angle, &offmap) -
 * the map axes come from its corner bones (+0x120 / +0x12C, FUN_106ec6c0) - and sets the arrow's local position
 * (FUN_104e01b0(obj, x, y, z + fMarkerPlayerZ +0xD0)) and local angles (FUN_104e01c0(obj, 0, 0, player yaw)), each
 * after FUN_104dd4f0(obj). vf+0x10 is hooked in the class vtable; after it, a second arrow of the same archetype is
 * attached to the map model the way the game attaches markers (FUN_104e11b0(map obj, child handle, &corner bone +0xC0, 0, 0),
 * which drops one reference of the handle) and placed the same way at the avatar's point, turned by the heading
 * difference avatar - our player, and put in the map's render group (FUN_106eca20). Writing an entity's matrix
 * directly did not move what is drawn.
 * Visibility: FUN_104ddb20(obj, on); hidden 300 ms after the map stops updating. */
static void *g_map_orig;
static volatile DWORD g_map_seen;
static unsigned g_map_faults;
/* the arrows we add to the map. Colours by role: the host is always green, the joiner always yellow (coop.PeerPosition,
 * see g_mk_arch). Slot 0: the other player's arrow (yellow on the host, green on the joiner). Slot 1, joiner only: our
 * own arrow in yellow; the game's own (green) player arrow is hidden while it shows. */
typedef struct { unsigned long long id; BYTE *parent; int shown; const char *arch; } MapMk;
static MapMk g_mk[2];
#define MK_GREEN "gadgets.ObjectiveIcons.PlayerPosition"
static int g_mk_noyellow;          /* coop.PeerPosition could not be spawned (no arrow patch): all green */
typedef char (__attribute__((thiscall)) *w2m_t)(void *self, int region, float *ref, float *world, float *out, float *ang, char *off);
typedef void (__fastcall *eflush_t)(void *obj);
typedef void (__attribute__((thiscall)) *eset3_t)(void *obj, float x, float y, float z);
typedef void (__attribute__((thiscall)) *evis_t)(void *obj, unsigned on);
typedef void (__attribute__((thiscall)) *eattach_t)(void *parent, void *child_handle, void *bone, int a, int b);
static int __attribute__((noinline)) map_w2m(BYTE *self, float *world, float *out)
{
    DWORD seh;
    float ang = 0;
    char off = 0;
    int r;
    __asm__ volatile("movl %%fs:0, %0" : "=r"(seh));
    g_enc_seh = seh; g_enc_tid = GetCurrentThreadId();
    if (__builtin_setjmp(g_enc_jb)) {
        g_enc_guard = 0;
        if (++g_map_faults <= 10) logf_("map: fault in the world-to-map call (%u)", g_map_faults);
        return 0;
    }
    g_enc_guard = 1;
    r = ((w2m_t)(g_base + 0x6ED0B0))(self, *(int *)(self + 0x114), world, world, out, &ang, &off);
    g_enc_guard = 0;
    return r != 0;
}
static BYTE *hobj(BYTE *h) { return h && !IsBadReadPtr(h, 0x10) ? *(BYTE **)(h + 0xC) : NULL; }
static void ent_show(BYTE *o, int on)
{
    ((eflush_t)(g_base + 0x4DD4F0))(o);
    ((evis_t)(g_base + 0x4DDB20))(o, (unsigned)on);
}
static void mk_show(MapMk *m, BYTE *o, int on)
{
    if (!o || m->shown == on) return;
    ent_show(o, on);
    m->shown = on;
}
static void mk_hide(MapMk *m)
{
    void *hd = NULL;
    BYTE *o = m->id ? entity_obj(m->id, &hd) : NULL;
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    mk_show(m, o, 0);
}
/* one of our arrows onto the map model at local (x, y) with yaw a */
static void mk_place(BYTE *self, BYTE *mapobj, MapMk *m, void *h, BYTE *o, const float *l, float a)
{
    if (m->parent != mapobj) {
        (*(int *)((BYTE *)h + 8))++;                  /* the attach call releases one reference */
        ((eflush_t)(g_base + 0x4DD4F0))(mapobj);
        /* on the map's lower left corner bone (+0xC0, sMapCornerDownLeftBone), as FUN_106f07d0 attaches markers;
         * on the model root ("none") the arrow sat behind the paper */
        ((eattach_t)(g_base + 0x4E11B0))(mapobj, h, self + 0xC0, 0, 0);
        /* then, as FUN_106f07d0 does: show it and FUN_106eca20(this, handle) - puts its graphic component in the
         * map's render group (vf+0x98 / +0xA0 / +0xAC); without it the attached arrow was never drawn. Releases
         * one reference too. */
        ent_show(o, 1);
        (*(int *)((BYTE *)h + 8))++;
        ((void (__attribute__((thiscall)) *)(void *, void *))(g_base + 0x6ECA20))(self, h);
        m->parent = mapobj; m->shown = -1;
        logf_("map: arrow %s attached to the map model %p", m->arch, mapobj);
    }
    ((eflush_t)(g_base + 0x4DD4F0))(o);
    ((eset3_t)(g_base + 0x4E01B0))(o, l[0], l[1], l[2] + *(float *)(self + 0xD0));
    ((eflush_t)(g_base + 0x4DD4F0))(o);
    ((eset3_t)(g_base + 0x4E01C0))(o, 0, 0, a);
    {
        /* draw order, every frame as the game does for its own arrow (FUN_106ee040 -> FUN_106eb590(graphic comp, icons below
         * + 1)): without it our arrows lay under the icons and the paper of the two larger zoom modes */
        void *gc = ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(o, (void *)(g_base + 0xFDF1AC));
        if (gc) ((void (__cdecl *)(void *, int))(g_base + 0x6EB590))(gc, m == g_mk ? 62 : 63);
    }
    mk_show(m, o, 1);
}
static void map_place(BYTE *self)
{
    static DWORD lastlog;
    void *hm = NULL, *ha = NULL, *h0 = NULL, *h1 = NULL;
    BYTE *pm, *mo, *mapobj, *me, *av, *o0, *o1;
    float w[3], l[3], lp[3], pa[3], *ang, a;
    DWORD now0 = GetTickCount();
    static BYTE *g_map_mine;
    static DWORD g_map_mine_t;
    pm = hobj(*(BYTE **)(self + 0x110));
    mo = *(BYTE **)(self + 0x38);
    mapobj = mo && !IsBadReadPtr(mo, 0xC) ? hobj(*(BYTE **)(mo + 8)) : NULL;
    if (mapobj) {
        /* the other player's map: the avatar holds a GPS gadget of its own (avgps) while the peer looks at its map, with a
         * map of its own. Both are updated every frame and pulled our arrows over from ours; only ours counts */
        static BYTE *known[2];
        unsigned long long mid = st_hid(*(BYTE **)(mo + 8));
        int k = (g_av_gps && mid == g_av_gps) || (g_map_mine && g_map_mine != self && now0 - g_map_mine_t < 300);
        if (known[k] != mapobj) { known[k] = mapobj; logf_("map: %s map %p, model %llu, zoom mode %d", k ? "the avatar's" : "our", self, mid, *(int *)(self + 0x138)); }
        if (k) return;
        g_map_mine = self; g_map_mine_t = now0;
    }
    g_map_seen = now0;
    me = entity_obj(g_net_id, &hm);
    av = g_av_id ? entity_obj(g_av_id, &ha) : NULL;
    o0 = g_mk[0].id ? entity_obj(g_mk[0].id, &h0) : NULL;
    o1 = g_mk[1].id ? entity_obj(g_mk[1].id, &h1) : NULL;
    if (pm && mapobj && me) {
        memcpy(lp, me + 0x60, sizeof lp);
        if (map_w2m(self, lp, lp)) {
            /* our player's yaw as the game reads it for its arrow (FUN_104df830: angles, z at +8) */
            ((eflush_t)(g_base + 0x4DD4F0))(me);
            ang = ((float *(__attribute__((thiscall)) *)(void *, float *))(g_base + 0x4DF830))(me, pa);
            if (o0 && h0 && av) {
                memcpy(w, av + 0x60, sizeof w);
                if (map_w2m(self, w, l)) {
                    /* heading difference avatar - our player (entity row 0 = facing): the avatar's is the one the peer
                     * sends; the avatar entity's own matrix is turned by NetPlayer every frame and made the arrow spin */
                    a = ang[2] + g_mk_yaw + g_mk_sign * (atan2f(g_remote.dir[1], g_remote.dir[0]) - atan2f(*(float *)(me + 0x34), *(float *)(me + 0x30)));
                    l[0] += g_mk_dbg[0]; l[1] += g_mk_dbg[1];
                    mk_place(self, mapobj, &g_mk[0], h0, o0, l, a);
                    if (GetTickCount() - lastlog > 10000) {
                        lastlog = GetTickCount();
                        logf_("map: other player at (%.4f %.4f), we at (%.4f %.4f), yaw %.2f / ours %.2f, mode %d", l[0], l[1], lp[0], lp[1], a, ang[2],
                              *(int *)(self + 0x138));
                    }
                }
            } else mk_show(&g_mk[0], o0, 0);
            if (o1 && h1) {
                /* the joiner's own arrow in yellow, where the game puts its green one, which is hidden */
                mk_place(self, mapobj, &g_mk[1], h1, o1, lp, ang[2]);
                ent_show(pm, 0);
            }
        }
    } else { mk_show(&g_mk[0], o0, 0); mk_show(&g_mk[1], o1, 0); }
    if (hm) (*(int *)((BYTE *)hm + 8))--;
    if (ha) (*(int *)((BYTE *)ha + 8))--;
    if (h0) (*(int *)((BYTE *)h0 + 8))--;
    if (h1) (*(int *)((BYTE *)h1 + 8))--;
}
static void __attribute__((thiscall)) map_hook(BYTE *self, void *dt)
{
    ((void (__attribute__((thiscall)) *)(void *, void *))g_map_orig)(self, dt);
    if (!g_quitting) map_place(self);
}
/* FUN_10553470 (link component +0x78 of an entity that leaves the world) unlinks its children until none is left, each with
 * FUN_104e01d0. That does nothing for a child that is no longer in the world or has lost its link flag (+0x70 & 0x400): our
 * arrow on the map model. The game then hung for good while loading a save. The same loop runs here first, and a child that
 * the game did not unlink is taken off the list */
static void *g_unlink_orig;
static void __fastcall unlink_hook(BYTE *lk)
{
    BYTE *par = *(BYTE **)(*(BYTE **)(lk + 8) + 0xC);
    unsigned n;
    while (par && (n = *(unsigned *)(lk + 0x30)) != 0) {
        BYTE *c = *(BYTE **)((*(BYTE ***)(lk + 0x2C))[n - 1] + 0xC);
        unsigned lo = 0, hi = 0;
        if (c) {
            ((eflush_t)(g_base + 0x4DD4F0))(c);
            lo = *(unsigned *)(c + 8); hi = *(unsigned *)(c + 12);
            ((eflush_t)(g_base + 0x4DD4F0))(par);
            ((void (__attribute__((thiscall)) *)(BYTE *, unsigned, unsigned))(g_base + 0x4E01D0))(par, lo, hi);
        }
        if (*(unsigned *)(lk + 0x30) < n) continue;
        logf_("unlink: child %llu (%s) taken off the list, the game would wait for it forever", ((unsigned long long)hi << 32) | lo,
              !c ? "gone" : *(BYTE **)(par + 0x78) != lk ? "not this parent's component" : *(unsigned *)(c + 0x70) & 0x400 ? "linked" : "no link flag");
        *(unsigned *)(lk + 0x30) = n - 1;
    }
    ((void (__fastcall *)(BYTE *))g_unlink_orig)(lk);
}
static void unlink_install(void)
{
    static const BYTE pro[12] = { 0x53, 0x55, 0x56, 0x8B, 0xF1, 0x80, 0xBE, 0xC6, 0, 0, 0, 0 };
    if (g_unlink_orig) return;
    if (memcmp(g_base + 0x553470, pro, sizeof pro)) { logf_("unlink: unexpected bytes at 553470, no hook"); return; }
    g_unlink_orig = make_detour(g_base + 0x553470, 5, (void *)unlink_hook, 1);
}
/* main thread: hook once, spawn our arrows while the map is in use, hide them when the map is put away */
static void map_tick(DWORD now)
{
    int k, joiner = g_npc_role == 2;
    const char *yellow = g_mk_noyellow ? MK_GREEN : "coop.PeerPosition";
    if (!g_map_orig && g_base) {
        void **slot = (void **)(g_base + 0xE99EC0 + 0x10);   /* vtable E99EC0, slot 4: FUN_106f4d30 */
        DWORD old;
        if (*slot == (void *)(g_base + 0x6F4D30) && VirtualProtect(slot, 4, PAGE_READWRITE, &old)) {
            g_map_orig = *slot; *slot = (void *)map_hook;
            VirtualProtect(slot, 4, old, &old);
            logf_("map: per-frame method of the map hooked");
        } else { g_map_orig = (void *)1; logf_("map: unexpected map vtable slot %p, not hooked", *slot); }
    }
    g_mk[0].arch = g_mk_arch[0] ? g_mk_arch : joiner ? MK_GREEN : yellow;
    g_mk[1].arch = joiner && !g_mk_noyellow ? yellow : NULL;
    for (k = 0; k < 2; k++) {
        MapMk *m = &g_mk[k];
        int want = k == 0 ? g_av_id != 0 : m->arch != NULL;
        if (m->id) {
            void *hd = NULL;
            BYTE *o = entity_obj(m->id, &hd);
            if (hd) (*(int *)((BYTE *)hd + 8))--;
            if (!o) { logf_("map: our arrow %llu is gone (a load?)", m->id); m->id = 0; m->parent = NULL; g_map_seen = 0; }   /* not again before the map is drawn */
        }
        if (m->id && ((k == 0 && g_mk_respawn) || !want)) {
            char code[96], out[32];
            snprintf(code, sizeof code, "RemoveEntity('%llu') __out = 'removed'", m->id);
            lua_eval(code, out, sizeof out);
            m->id = 0; m->parent = NULL;
        }
        if (!m->id && want && g_map_seen && now - g_map_seen < 1000) {
            char out[64], code[200];
            /* spawned near the players (one spawned far below the world, z -10000, was never drawn) */
            snprintf(code, sizeof code, "__out = tostring(SpawnEntityFromArchetype('%s', %.2f, %.2f, %.2f, 0, 0, 0))",
                     m->arch, g_remote.pos[0], g_remote.pos[1], g_remote.pos[2] + 1.0f);
            lua_eval(code, out, sizeof out);
            m->id = strtoull(out, NULL, 10);
            if (m->id == 0xFFFFFFFFFFFFFFFFull) m->id = 0;
            if (!m->id && strcmp(m->arch, MK_GREEN)) {
                logf_("map: no archetype %s (%s): the arrow patch is missing, all arrows stay green", m->arch, out);
                g_mk_noyellow = 1;
                if (m->arch == g_mk_arch) g_mk_arch[0] = 0;
                return;
            }
            m->parent = NULL;
            logf_("map: arrow %s spawned for %s: %s", m->arch, k ? "us" : "the other player", out);
        }
        if (m->id && now - g_map_seen > 300) mk_hide(m);
    }
    g_mk_respawn = 0;
}
/* Player damage handler FUN_106a2880 (thiscall: the player's damage component, stim; ret 4), found with hpwbp: the
 * health falls at D+103F7E from 2B788A <- 29DA37 <- this handler; it is reached without the entity stim path that
 * st_hook sees. Pushing into the other player's avatar gave impact stims (type 7) here: 5-16 HP a bump on both copies
 * (owner: "damage on collision"); those were collision stims, now dropped in st_hook. Research only: pdmglog 1 hooks it
 * and logs every stim (set before the copy loads its save). */
static void *g_pdmg_orig;
static void __attribute__((thiscall)) pdmg_hook(BYTE *self, BYTE *st)
{
    if (g_pdmglog && st && !IsBadReadPtr(st, 0x60)) {
        static unsigned n;
        if (++n <= 200) logf_("pdmg: self %p owner %llu, stim vt %lx type %d amount %d flags %x src %llu inst %llu, avatar %.1f m", self,
                              self && !IsBadReadPtr(self + 8, 4) ? st_hid(*(BYTE **)(self + 8)) : 0ull, (unsigned long)(*(DWORD *)st - (DWORD)g_base),
                              *(int *)(st + 0x48), *(int *)(st + 0x58), *(unsigned *)(st + 0x5C), st_hid(*(BYTE **)(st + 0x3C)), st_hid(*(BYTE **)(st + 0x40)), av_dist_me());
    }
    ((void (__attribute__((thiscall)) *)(BYTE *, BYTE *))g_pdmg_orig)(self, st);
}
/* Collision stim constructor FUN_100682f0 (thiscall stim, src handle, instigator handle, other handle, 7 more; type 4,
 * class E130A0). Callers (call sites): 510A58 / 510BCB, 5465C2 / 546698 and 545BF0 (character controller), 69F38.
 * coll log (research): who builds one while the avatar is within 3 m. */
static void *g_coll_orig;
static void *__attribute__((thiscall)) coll_hook(BYTE *st, BYTE *h2, BYTE *h3, BYTE *h4, void *a5, void *a6, void *a7, void *a8, void *a9, int a10, void *a11)
{
    typedef void *(__attribute__((thiscall)) *orig_t)(BYTE *, BYTE *, BYTE *, BYTE *, void *, void *, void *, void *, void *, int, void *);
    if (g_colllog && g_av_id && av_near_me(3.0f)) {
        static unsigned n;
        if (++n <= 200) logf_("coll: from D+%lx src %llu inst %llu other %llu (us %llu, avatar %llu), avatar %.1f m",
                              (unsigned long)((DWORD)__builtin_return_address(0) - (DWORD)g_base), st_hid(h2), st_hid(h3), st_hid(h4), g_net_id, g_av_id, av_dist_me());
    }
    return ((orig_t)g_coll_orig)(st, h2, h3, h4, a5, a6, a7, a8, a9, a10, a11);
}
static void pdmg_install(void)
{
    static const BYTE pro[7] = { 0x83, 0xEC, 0x14, 0x53, 0x55, 0x56, 0x57 };
    if (!g_coll_orig && g_colllog) {
        static const BYTE cp[6] = { 0x53, 0x55, 0x56, 0x57, 0x8B, 0xF1 };
        if (memcmp(g_base + 0x682F0, cp, 6)) { logf_("coll: unexpected bytes at 682F0"); g_coll_orig = (void *)1; }
        else { g_coll_orig = make_detour(g_base + 0x682F0, 6, (void *)coll_hook, 1); logf_("coll: collision stim ctor hook on 682F0 installed"); }
    }
    if (g_pdmg_orig || !g_pdmglog) return;
    if (memcmp(g_base + 0x6A2880, pro, 7)) { logf_("bump: unexpected bytes at 6A2880, no damage hook"); g_pdmg_orig = (void *)1; return; }
    g_pdmg_orig = make_detour(g_base + 0x6A2880, 7, (void *)pdmg_hook, 1);
    logf_("bump: player damage hook on 6A2880 installed");
}
/* our player's health, logged when it changes (to tell real damage from hit reactions) */
static void hp_tick(DWORD now)
{
    static DWORD last;
    static float prev = -1;
    void *hd = NULL;
    BYTE *me;
    float hp, mx;
    if (now - last < 250) return;
    last = now;
    pdmg_install();
    me = g_net_id ? entity_obj(g_net_id, &hd) : NULL;
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!me) return;
    hp = npc_hp(me, &mx);
    if (prev >= 0 && fabsf(hp - prev) >= 1.0f) logf_("health: %.0f -> %.0f of %.0f", prev, hp, mx);
    prev = hp;
}
/* ---- vehicle sync (VEH1) ----
 * World vehicles keep their save ids, so both sides know them by id. The driver owns a vehicle: each side sends the
 * vehicle its own player drives (and the seat its player sits in, driver or not); the host also sends the vehicles
 * moving near either player that the joiner does not drive (AI drivers, pushed or rolling cars). The receiver turns
 * those into puppets: the Havok body gets velocities that steer it onto the sender's pose (teleport when far off), so
 * wheels and collisions stay physical. Body = vehicle phys comp FDE25C +0x60 [0] +0x30 (rigid body wrapper, vtable
 * E67390): +0x20 get / +0x50 set linear vel, +0x28 / +0x54 angular, +0x48 set position, +0x4C set rotation (x y z w).
 * The other player's seat goes to the avatar: engine seat call D8050 + beautifier profile "vehicle" (its NetPlayer
 * already follows the seat position from the player packets). */
#define VEH_MAGIC 0x31484556u      /* "VEH1" */
#define VEH_MAX 12
#define VF_DRIVE 1                 /* the sender's player drives it: its pose is authoritative */
#define VF_SEAT 2                  /* the sender's player sits in seat `seat` */
#define VF_HOST 4                  /* host-run (no player in it): authoritative unless we drive it */
#define VF_TARGET 8                /* the sender's player is heading for it (pressed use, getting in) */
#define VF_EXIT 16                 /* the sender's player is getting out of it */
typedef struct { unsigned long long id; float pos[3], q[4], vel[3], avel[3]; unsigned char flags, seat, pad[2]; } VehEnt;
typedef struct { unsigned magic, seq, count; VehEnt e[VEH_MAX]; } VehPkt;
static int g_vehsync = 1;          /* vehsync 0|1 */
static unsigned g_veh_rx, g_veh_tx, g_veh_snaps, g_veh_unknown;
static struct { unsigned long long id; VehEnt e; DWORD t; int snapped; } g_vp[VEH_MAX];         /* puppets */
static struct { unsigned long long id; float pos[3]; DWORD moving, sent; } g_vh[32];             /* host's nearby list */
static int g_vh_n;
static unsigned long long g_vh_build[32];
static int g_vh_bn;
static unsigned long long g_peer_veh = ~0ULL, g_av_veh = ~0ULL;   /* the peer's player vehicle (packets) / where our avatar sits */
static int g_peer_seat = -1;
static DWORD g_peer_veh_t, g_peer_target_t;
static unsigned long long g_peer_target = ~0ULL;
static unsigned long long g_peer_drives[VEH_MAX];
static DWORD g_peer_drives_t[VEH_MAX];

static BYTE *veh_body(unsigned long long id)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    void *hd = NULL;
    BYTE *obj = entity_obj(id, &hd), *pc, *arr, *po, *w;
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!obj || !(pc = ((gcomp_t)(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDE25C))) || IsBadReadPtr(pc, 0x68)) return NULL;
    if (*(int *)(pc + 0x64) < 1 || !(arr = *(BYTE **)(pc + 0x60)) || IsBadReadPtr(arr, 4) || !(po = *(BYTE **)arr) || IsBadReadPtr(po, 0x34)) return NULL;
    w = *(BYTE **)(po + 0x30);
    return w && !IsBadReadPtr(w, 0x70) && *(unsigned *)w == (unsigned)(g_base + 0xE67390) && *(void **)(w + 0x68) ? w : NULL;
}
typedef void (__attribute__((thiscall)) *vbody_t)(void *w, float *v);
/* the body calls read and write the vector with MOVAPS: it must be 16-byte aligned (a stack array crashed B) */
static void vb(BYTE *w, int off, float *v)
{
    static float t[4] __attribute__((aligned(16)));   /* main thread only; gcc does not realign the stack */
    memcpy(t, v, sizeof t);
    ((vbody_t)(*(void ***)w)[off / 4])(w, t);
    memcpy(v, t, 3 * sizeof(float));
    if (off == 0x4C) v[3] = t[3];
}
/* rotation of an entity matrix (rows +0x30/+0x40/+0x50 = local x/y/z axes in world) as a quaternion x y z w */
static void veh_m2q(const BYTE *o, float *q)
{
    const float *X = (const float *)(o + 0x30), *Y = (const float *)(o + 0x40), *Z = (const float *)(o + 0x50);
    /* R columns = axes: R[r][c] = axis_c[r] */
    float m00 = X[0], m11 = Y[1], m22 = Z[2], t = m00 + m11 + m22, s;
    if (t > 0) { s = sqrtf(t + 1.0f) * 2; q[3] = 0.25f * s; q[0] = (Y[2] - Z[1]) / s; q[1] = (Z[0] - X[2]) / s; q[2] = (X[1] - Y[0]) / s; }
    else if (m00 > m11 && m00 > m22) { s = sqrtf(1.0f + m00 - m11 - m22) * 2; q[3] = (Y[2] - Z[1]) / s; q[0] = 0.25f * s; q[1] = (Y[0] + X[1]) / s; q[2] = (Z[0] + X[2]) / s; }
    else if (m11 > m22) { s = sqrtf(1.0f + m11 - m00 - m22) * 2; q[3] = (Z[0] - X[2]) / s; q[0] = (Y[0] + X[1]) / s; q[1] = 0.25f * s; q[2] = (Z[1] + Y[2]) / s; }
    else { s = sqrtf(1.0f + m22 - m00 - m11) * 2; q[3] = (X[1] - Y[0]) / s; q[0] = (Z[0] + X[2]) / s; q[1] = (Z[1] + Y[2]) / s; q[2] = 0.25f * s; }
}
/* rotation taking a to b as angle * axis (world), for steering by angular velocity */
static void veh_qerr(const float *a, const float *b, float *out)
{
    /* e = b * conj(a) */
    float ax = -a[0], ay = -a[1], az = -a[2], aw = a[3];
    float ex = b[3] * ax + b[0] * aw + b[1] * az - b[2] * ay;
    float ey = b[3] * ay - b[0] * az + b[1] * aw + b[2] * ax;
    float ez = b[3] * az + b[0] * ay - b[1] * ax + b[2] * aw;
    float ew = b[3] * aw - b[0] * ax - b[1] * ay - b[2] * az, sn, ang;
    if (ew < 0) { ex = -ex; ey = -ey; ez = -ez; ew = -ew; }
    sn = sqrtf(ex * ex + ey * ey + ez * ez);
    if (sn < 1e-5f) { out[0] = out[1] = out[2] = 0; return; }
    ang = 2.0f * atan2f(sn, ew);
    out[0] = ex / sn * ang; out[1] = ey / sn * ang; out[2] = ez / sn * ang;
}
/* fill an entry from our world; 0 when the vehicle or its body is not there */
static int veh_fill(unsigned long long id, VehEnt *e)
{
    void *hd = NULL;
    BYTE *obj = entity_obj(id, &hd), *w = veh_body(id);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!obj || !w) return 0;
    memset(e, 0, sizeof *e);
    e->id = id;
    memcpy(e->pos, obj + 0x60, sizeof e->pos);
    veh_m2q(obj, e->q);
    { float t[4] = { 0, 0, 0, 0 }; vb(w, 0x20, t); memcpy(e->vel, t, sizeof e->vel); vb(w, 0x28, t); memcpy(e->avel, t, sizeof e->avel); }
    return 1;
}
static int veh_peer_drives(unsigned long long id, DWORD now)
{
    int i;
    for (i = 0; i < VEH_MAX; i++) if (g_peer_drives[i] == id && now - g_peer_drives_t[i] < 1000) return 1;
    return 0;
}
static void veh_scan_cb(unsigned long long id, BYTE *obj, BYTE *comp, void *ctx)
{
    const float *mp = (const float *)ctx;
    float dx = *(float *)(obj + 0x60) - mp[0], dy = *(float *)(obj + 0x64) - mp[1], ex = *(float *)(obj + 0x60) - mp[2], ey = *(float *)(obj + 0x64) - mp[3];
    (void)comp;
    if (g_vh_bn < 32 && (dx * dx + dy * dy < 150.0f * 150.0f || ex * ex + ey * ey < 150.0f * 150.0f)) g_vh_build[g_vh_bn++] = id;
}
/* our player's vehicle and seat (~0 / -1 when on foot), and whether that seat is the driver's */
static unsigned long long veh_mine(int *seat, int *drive)
{
    unsigned long long v = pawn_bb_u64(g_net_id, 0xFD1BA782u);
    BYTE *im = v != ~0ULL ? veh_impl(v) : NULL;
    int s = im ? veh_seat_of(im, g_net_id) : -1;
    *seat = s; *drive = s >= 0 && *(int *)(*(BYTE **)(im + 0xC) + s * VEH_SEAT_STRIDE + 0x10) == 1;
    return im ? v : ~0ULL;
}
static void veh_send_tick(DWORD now)
{
    static DWORD last_send, last_scan;
    static unsigned seq;
    static IncScan vs;
    static float mp[4];
    VehPkt pk;
    unsigned long long mine;
    int i, n = 0, mydrive, myseat;
    if (!g_vehsync || g_ns == INVALID_SOCKET || !player_ready(g_net_id)) return;
    /* host: re-pick the vehicles within 150 m of us or the avatar, a pass every 10 s spread over frames */
    if (g_npc_role == 1) {
        static DWORD vend;   /* the next pass starts 10 s after the last one ended (a time-limited pass takes ~30 s) */
        if (!vs.busy && (!last_scan || now - vend > 10000)) {
            void *hd = NULL;
            BYTE *me = entity_obj(g_net_id, &hd), *av;
            if (hd) { (*(int *)((BYTE *)hd + 8))--; hd = NULL; }
            memset(mp, 0, sizeof mp);
            if (me) memcpy(mp, me + 0x60, 2 * sizeof(float));
            av = g_av_id ? entity_obj(g_av_id, &hd) : NULL;
            if (hd) (*(int *)((BYTE *)hd + 8))--;
            if (av) memcpy(mp + 2, av + 0x60, 2 * sizeof(float)); else { mp[2] = mp[0]; mp[3] = mp[1]; }
            g_vh_bn = 0; last_scan = now; vs.busy = 0; vs.vt = 0xE1A790; vs.hoff = 8;
            npc_scan_step(&vs, 0, veh_scan_cb, mp);
        }
        if (vs.busy && npc_scan_step(&vs, 16u << 20, veh_scan_cb, mp)) {
            int j, k, old = g_vh_n;
            vend = now;
            for (j = 0; j < g_vh_bn; j++) {
                for (k = 0; k < g_vh_n && g_vh[k].id != g_vh_build[j]; k++) ;
                if (k == g_vh_n && g_vh_n < 32) { memset(&g_vh[g_vh_n], 0, sizeof g_vh[0]); g_vh[g_vh_n++].id = g_vh_build[j]; }
            }
            for (k = 0; k < g_vh_n; k++) {   /* drop the ones no longer near */
                for (j = 0; j < g_vh_bn && g_vh_build[j] != g_vh[k].id; j++) ;
                if (j == g_vh_bn) g_vh[k--] = g_vh[--g_vh_n];
            }
            if (g_vh_n != old) logf_("vehsync host: %d vehicles within 150 m of us or the avatar (pass %lu ms)", g_vh_n, GetTickCount() - last_scan);
        }
    }
    mine = veh_mine(&myseat, &mydrive);
    /* 20 Hz while we drive, 10 Hz otherwise */
    if (now - last_send < (mydrive ? 50u : 100u)) return;
    last_send = now;
    memset(&pk, 0, sizeof pk);
    if (mine != ~0ULL && veh_fill(mine, &pk.e[n])) {
        /* seat state 2 getting in, 4 seated, 1 then 3 getting out: say so at once, the avatar's get-out then runs
         * alongside ours (waiting until we were out left it ~1.8 s behind) */
        BYTE *im = veh_impl(mine);
        int ss = im && myseat >= 0 ? *(int *)(*(BYTE **)(im + 0xC) + myseat * VEH_SEAT_STRIDE + 0x30) : 4;
        pk.e[n].flags = (ss == 1 || ss == 3 ? VF_EXIT : VF_SEAT) | (mydrive ? VF_DRIVE : 0);
        pk.e[n].seat = (unsigned char)(myseat < 0 ? 0 : myseat);
        n++;
    }
    if (mine == ~0ULL) {
        /* heading for a vehicle (use pressed, walking up / getting in): the avatar starts getting in with us */
        unsigned long long tg = pawn_bb_u64(g_net_id, 0x1BAA9B71u);
        if (tg != ~0ULL && veh_fill(tg, &pk.e[n])) { pk.e[n].flags = VF_TARGET; n++; }
    }
    if (g_npc_role == 1)
        for (i = 0; i < g_vh_n && n < VEH_MAX; i++) {
            VehEnt *e = &pk.e[n];
            float sp, dx, dy, dz;
            if (g_vh[i].id == mine || veh_peer_drives(g_vh[i].id, now) || !veh_fill(g_vh[i].id, e)) continue;
            sp = e->vel[0] * e->vel[0] + e->vel[1] * e->vel[1] + e->vel[2] * e->vel[2] + e->avel[0] * e->avel[0] + e->avel[1] * e->avel[1] + e->avel[2] * e->avel[2];
            dx = e->pos[0] - g_vh[i].pos[0]; dy = e->pos[1] - g_vh[i].pos[1]; dz = e->pos[2] - g_vh[i].pos[2];
            if (sp > 0.04f || dx * dx + dy * dy + dz * dz > 0.01f) g_vh[i].moving = now;
            memcpy(g_vh[i].pos, e->pos, sizeof g_vh[i].pos);
            /* moving, or up to 2 s after it stopped so the resting pose arrives; still ones every 5 s */
            if (now - g_vh[i].moving > 2000 && now - g_vh[i].sent < 5000) continue;
            e->flags = VF_HOST; g_vh[i].sent = now; n++;
        }
    if (!n) return;
    pk.magic = VEH_MAGIC; pk.seq = ++seq; pk.count = n;
    sendto(g_ns, (char *)&pk, (int)(offsetof(VehPkt, e) + n * sizeof(VehEnt)), 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    g_veh_tx++;
}
static void veh_rx(const VehPkt *pk, int len)
{
    DWORD now = GetTickCount();
    unsigned i, n = pk->count;
    if (!g_vehsync || n > VEH_MAX || len != (int)(offsetof(VehPkt, e) + n * sizeof(VehEnt))) return;
    g_veh_rx++;
    for (i = 0; i < n; i++) {
        const VehEnt *e = &pk->e[i];
        int j, f = -1;
        if (e->flags & VF_SEAT) { g_peer_veh = e->id; g_peer_seat = e->seat; g_peer_veh_t = now; }
        if (e->flags & VF_TARGET) { g_peer_target = e->id; g_peer_target_t = now; }
        if ((e->flags & VF_EXIT) && g_peer_veh == e->id) g_peer_veh = ~0ULL;
        if (e->flags & VF_DRIVE) {
            for (j = 0; j < VEH_MAX && g_peer_drives[j] != e->id && now - g_peer_drives_t[j] < 1000; j++) ;
            if (j < VEH_MAX) { g_peer_drives[j] = e->id; g_peer_drives_t[j] = now; }
        }
        if (!(e->flags & (VF_DRIVE | VF_HOST))) continue;
        if (!veh_body(e->id)) {
            if (++g_veh_unknown <= 20) logf_("vehsync: vehicle %llx from the peer is not in our world (or has no body)", e->id);
            continue;
        }
        for (j = 0; j < VEH_MAX; j++) if (g_vp[j].id == e->id) { f = j; break; }
        if (f < 0) for (j = 0; j < VEH_MAX; j++) if (!g_vp[j].id || now - g_vp[j].t > 3000) { f = j; break; }
        if (f < 0) continue;
        if (g_vp[f].id != e->id) { memset(&g_vp[f], 0, sizeof g_vp[f]); g_vp[f].id = e->id; logf_("vehsync: puppet for vehicle %llx", e->id); }
        g_vp[f].e = *e; g_vp[f].t = now;
    }
}
/* steer the puppets every frame */
static void veh_puppet_tick(DWORD now)
{
    int i, myseat, mydrive;
    unsigned long long mine = veh_mine(&myseat, &mydrive);
    for (i = 0; i < VEH_MAX; i++) {
        const VehEnt *e = &g_vp[i].e;
        void *hd = NULL;
        BYTE *obj, *w;
        float dt, tp[3], err[3], d2, cq[4], re[3], v[4], av[4], ang2;
        int k;
        if (!g_vp[i].id || now - g_vp[i].t > 1500) continue;
        if (g_vp[i].id == mine && mydrive) continue;   /* we drive it ourselves: ours wins, the peer gets our state */
        obj = entity_obj(g_vp[i].id, &hd);
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (!obj || !(w = veh_body(g_vp[i].id))) continue;
        dt = (now - g_vp[i].t) / 1000.0f;
        if (dt > 0.3f) dt = 0.3f;
        for (k = 0; k < 3; k++) { tp[k] = e->pos[k] + e->vel[k] * dt; err[k] = tp[k] - *(float *)(obj + 0x60 + 4 * k); }
        d2 = err[0] * err[0] + err[1] * err[1] + err[2] * err[2];
        veh_m2q(obj, cq);
        veh_qerr(cq, e->q, re);
        ang2 = re[0] * re[0] + re[1] * re[1] + re[2] * re[2];
        if (!g_vp[i].snapped || d2 > 16.0f || ang2 > 0.8f * 0.8f) {
            float p[4] = { tp[0], tp[1], tp[2], 0 }, q[4];
            memcpy(q, e->q, sizeof q);
            vb(w, 0x48, p); vb(w, 0x4C, q);
            g_vp[i].snapped = 1;
            if (++g_veh_snaps <= 40) logf_("vehsync: puppet %llx placed (off %.1f m, %.0f deg)", g_vp[i].id, sqrtf(d2), sqrtf(ang2) * 57.3f);
        }
        /* resting and in place: leave the body alone so it can sleep */
        if (d2 < 0.0025f && ang2 < 0.0004f && e->vel[0] * e->vel[0] + e->vel[1] * e->vel[1] + e->vel[2] * e->vel[2] < 0.0025f &&
            e->avel[0] * e->avel[0] + e->avel[1] * e->avel[1] + e->avel[2] * e->avel[2] < 0.0025f) continue;
        for (k = 0; k < 3; k++) { v[k] = e->vel[k] + 4.0f * err[k]; av[k] = e->avel[k] + 4.0f * re[k]; }
        v[3] = av[3] = 0;
        vb(w, 0x50, v); vb(w, 0x54, av);
    }
}
/* the other player's seat on our avatar */
/* leave by hand (fallback): the engine's get-out E5B40, then free the seat if it still holds the avatar and take the
 * seat out of the anim graph (v2A seat type, v53 seat index, as 151D50 set them); beautifier back to "standard" */
static void veh_avatar_force_out(BYTE *pw)
{
    BYTE *im = veh_impl(g_av_veh), *obj;
    void *hd = NULL, *bc;
    unsigned *v, prof = 0x10F7D787u;
    int s;
    if (im) {
        veh_seat_call(5, im, 0, pw);
        if ((s = veh_seat_of(im, g_av_id)) >= 0) {
            BYTE *st = *(BYTE **)(im + 0xC) + s * VEH_SEAT_STRIDE;
            *(unsigned long long *)(st + 0x28) = ~0ULL; *(int *)(st + 0x30) = 0; *(int *)(st + 0x24) = -1; st[0x21] = 0;
        }
    }
    obj = entity_obj(g_av_id, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if ((v = npc_animvars(obj))) { v[0x2A] = 0; v[0x53] = 0; }
    bc = obj ? ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4)) : NULL;
    if (bc) ((void (__attribute__((thiscall)) *)(void *, unsigned *))(g_base + 0xE97C0))(bc, &prof);
}
/* seat by hand (fallback, e.g. we joined while the peer already drove): the vehicle's get-in E5740 (nearest entry point
 * within impl +0x118), else D8050 into the peer's seat with seat state 4; beautifier profile for the seat type */
static void veh_avatar_force_in(BYTE *pw, BYTE *im)
{
    BYTE *obj;
    void *hd = NULL, *bc;
    unsigned prof;
    int type;
    if (g_peer_seat < 0 || g_peer_seat >= (int)*(unsigned *)(im + 0x10)) return;
    type = *(int *)(*(BYTE **)(im + 0xC) + g_peer_seat * VEH_SEAT_STRIDE + 0x10);
    veh_seat_call(4, im, 0, pw);
    if (veh_seat_of(im, g_av_id) < 0) {
        veh_seat_call(1, im, g_peer_seat, pw);
        if (veh_seat_of(im, g_av_id) == g_peer_seat) *(int *)(*(BYTE **)(im + 0xC) + g_peer_seat * VEH_SEAT_STRIDE + 0x30) = 4;
    }
    prof = type == 1 ? 0x1B80E486u : type == 2 ? 0xCE7A971Cu : 0xC83DA229u;   /* vehicle / mountedweapon / vehiclepassenger */
    obj = entity_obj(g_av_id, &hd);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    bc = obj ? ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4)) : NULL;
    if (bc) ((void (__attribute__((thiscall)) *)(void *, unsigned *))(g_base + 0xE97C0))(bc, &prof);
}
/* the other player's vehicle on our avatar. The avatar's GO state machine (Main Avatar vehicle graph in worlds.fat)
 * does the whole thing with its animations once it gets the target vehicle (blackboard 0x1BAA9B71) and the signal
 * entervehicle_new (CRC32 B2B02045): holster, get-in (the vehicle's E5740), Pawn_Generic_Vehicle_GetIn, seat choice,
 * Driving / Passenger; out with the signal exitvehicle (F1ACDD97, Pawn_Generic_Vehicle_GetOut). It starts when the
 * peer's player heads for a vehicle (its own target, VF_TARGET) or sits in one; hand-made seating only as a fallback. */
static void veh_avatar_tick(DWORD now)
{
    static int st, tries;   /* st: 0 on foot, 1 entering (signal sent), 2 in, 3 seated by hand, 4 getting out */
    static DWORD t, lost;
    unsigned long long want = g_peer_veh != ~0ULL ? g_peer_veh : g_peer_target, cur;
    BYTE *pw, *im;
    if (!g_av_id) { g_av_veh = ~0ULL; st = 0; return; }
    if (!(pw = pawn_comp_of(g_av_id))) return;
    cur = pawn_bb_u64(g_av_id, 0xFD1BA782u);
    if (g_av_veh != ~0ULL && want != g_av_veh) {
        /* the peer got out (or into another vehicle): out first */
        if (st == 1 || st == 2) {
            pawn_state_event(pw, 0xF1ACDD97u);   /* exitvehicle */
            st = 4; t = now;
            logf_("vehsync: avatar gets out of vehicle %llx (signal)", g_av_veh);
        } else if (st == 3 || (st == 4 && now - t > 4000)) {
            if (st == 4) logf_("vehsync: avatar still in vehicle %llx after the exit signal: out by hand", g_av_veh);
            veh_avatar_force_out(pw);
            st = 0;
        }
        if (st == 4 && cur == ~0ULL) st = 0;
        if (st == 0) { logf_("vehsync: avatar is out of vehicle %llx", g_av_veh); g_av_veh = ~0ULL; }
        return;
    }
    if (want == ~0ULL) return;
    if (!(im = veh_impl(want))) {
        if (g_av_veh != want) { g_av_veh = want; st = 3; logf_("vehsync: the peer's vehicle %llx is not in our world", want); }
        return;
    }
    if (g_av_veh != want) {
        pawn_bb_set_u64(g_av_id, 0x1BAA9B71u, want);
        pawn_state_event(pw, 0xB2B02045u);   /* entervehicle_new */
        g_av_veh = want; st = 1; t = now; tries = 0;
        logf_("vehsync: avatar heads for vehicle %llx (peer %s)", want, g_peer_veh != ~0ULL ? "seated" : "approaching");
        return;
    }
    if (st == 1) {
        if (cur == want) { st = 2; lost = 0; logf_("vehsync: avatar sits in vehicle %llx (state machine), seat %d", want, veh_seat_of(im, g_av_id)); }
        else if (now - t > 3000) {
            if (g_peer_veh == want && ++tries > 2) { veh_avatar_force_in(pw, im); st = 3; logf_("vehsync: avatar seated by hand in %llx seat %d", want, veh_seat_of(im, g_av_id)); }
            else { pawn_bb_set_u64(g_av_id, 0x1BAA9B71u, want); pawn_state_event(pw, 0xB2B02045u); t = now; }
        }
    } else if (st == 2 && g_peer_veh == want) {
        /* the engine put it out while the peer still sits (seen on A/B: the avatar stood on the roof again, e.g. with
         * both players in one car): get in again after 1 s */
        if (cur == want) lost = 0;
        else if (!lost) { lost = now | 1; logf_("vehsync: avatar lost vehicle %llx (current %llx, seat %d)", want, cur, veh_seat_of(im, g_av_id)); }
        else if (now - lost > 1000) { pawn_bb_set_u64(g_av_id, 0x1BAA9B71u, want); pawn_state_event(pw, 0xB2B02045u); st = 1; t = now; tries = 0; lost = 0; }
    } else if (st == 4) {
        /* the peer got back in while our avatar was still getting out: finish getting out, then in again */
        if (cur == ~0ULL || now - t > 4000) {
            if (cur != ~0ULL) veh_avatar_force_out(pw);
            logf_("vehsync: avatar is out of vehicle %llx, the peer is back in", g_av_veh);
            g_av_veh = ~0ULL; st = 0;
        }
    }
}
static void veh_tick(DWORD now)
{
    static DWORD last_log;
    if (!g_vehsync) return;
    /* a seated player's side sends its seat at 10-20 Hz; a joiner on foot sends no VEH1 at all, so the timeout is
     * checked here: no seat entry for 0.6 s = its player got out */
    if (g_peer_veh != ~0ULL && now - g_peer_veh_t > 600) g_peer_veh = ~0ULL;
    if (g_peer_target != ~0ULL && now - g_peer_target_t > 600) g_peer_target = ~0ULL;
    veh_send_tick(now);
    veh_puppet_tick(now);
    veh_avatar_tick(now);
    if (now - last_log > 5000 && (g_veh_rx || g_veh_tx)) {
        int i, np = 0;
        last_log = now;
        for (i = 0; i < VEH_MAX; i++) if (g_vp[i].id && now - g_vp[i].t < 1500) np++;
        logf_("vehsync: tx %u rx %u, %d live puppets, peer in %llx seat %d, avatar in %llx", g_veh_tx, g_veh_rx, np, g_peer_veh, g_peer_seat, g_av_veh);
    }
}

/* ---- state machine signals (SIG1). FUN_1029da10(driver, hash) passes a signal (CRC32 of its name) to every GO state
 * machine of a pawn (driver = pawn comp vf+0x78). 255 call sites: interactions (doors, healing, pickups), vehicles,
 * weapons, reactions. The detour records the signals our own player's driver gets (any thread, lock-free ring); the
 * main thread sends them to the peer, whose probe passes them to the avatar's driver the same way. ---- */
#define SIG_MAGIC 0x31474953u      /* "SIG1" */
#define SIG_N 8
typedef struct { unsigned magic, seq, n, hash[SIG_N]; } SigPkt;   /* hash[i] has seq - n + 1 + i */
static void *g_sig_orig;
static volatile unsigned g_sig_dropped;
static volatile int g_sig_inrx;      /* sig_rx is passing on the peer's signal */
static volatile DWORD g_sig_rl_t;    /* the peer's last single-shell reload signal */
static void *volatile g_sig_mydrv, *volatile g_sig_avdrv;
static volatile LONG g_sig_w;
static LONG g_sig_r;
static struct { unsigned hash, caller; void *drv; } g_sig_ring[512];
static unsigned g_sig_seq, g_sig_hist[SIG_N], g_sig_rx_seq, g_sig_tx, g_sig_rx;
static DWORD g_sig_new_t, g_sig_sent_t;
/* NPC reaction signals (Social graph c4dfa7f1), logged for any pawn with siglog 1: start_aimedat, stop_aimedat,
 * shove_player, start_shoved, player_pushed, start_charged, kill_gesture */
static const unsigned g_sig_watch[] = { 0x6699A29Cu, 0x3183E869u, 0x050EEBF3u, 0x3E95BCC4u, 0x79C9FA4Au, 0x49F9890Eu, 0xCAEAB4BEu };
static int sig_watched(unsigned h)
{
    unsigned i;
    for (i = 0; i < sizeof g_sig_watch / sizeof g_sig_watch[0]; i++) if (g_sig_watch[i] == h) return 1;
    return 0;
}
/* host: is this the state driver of a synced NPC's agent (NSG1)? */
/* off by default: a relayed loop_smart_terrain_layer (2E50267D) crashed the joiner 47 ms later (Dunia+282D52 reads a
 * null argument): the puppet's paused AI has no smart terrain data for the state the signal starts */
static int g_nsgsync = 0;          /* nsgsync 0|1 */
static int nsg_npc_drv(void *drv)
{
    int i;
    if (g_npc_role != 1 || !g_nsgsync) return 0;
    for (i = 0; i < 64; i++) if (g_nagent[i].drv == drv && g_nagent[i].id) return 1;
    return 0;
}
static int dn_blocks(unsigned hash);
static void __attribute__((thiscall)) sig_hook(void *drv, unsigned hash)
{
    if (drv && drv == g_sig_mydrv && dn_blocks(hash)) return;
    if (drv && (drv == g_sig_mydrv || g_siglog >= 2 || (g_siglog && drv == g_sig_avdrv) ||
                ((g_siglog || (g_nresync && g_npc_role == 2)) && sig_watched(hash)) || nsg_npc_drv(drv))) {
        LONG i = InterlockedIncrement(&g_sig_w) - 1;
        g_sig_ring[i & 511].hash = hash; g_sig_ring[i & 511].drv = drv;
        g_sig_ring[i & 511].caller = (unsigned)__builtin_return_address(0) - (unsigned)g_base;
    }
    /* a puppet takes orders from the host only. Its paused AI still runs and signals its pawn (FUN_109ff990: end_stp,
     * holsterweapon, drawweapon, stop_aimedat...): near the joiner's player puppets twitched, a shove took the weapon
     * away for 1.5 s (owner, A/B). The signals of AI code (900000-A10000) are still seen above (NRE1 forwards them) but
     * do not reach the pawn. npcsigdrop 0 lets them through. */
    if (g_npc_role == 2 && g_npcsigdrop && drv) {
        unsigned c = (unsigned)__builtin_return_address(0) - (unsigned)g_base;
        if (c >= 0x900000 && c < 0xA10000) {
            int j;
            for (j = 0; j < NPC_MAX; j++) if (g_np_drv[j] == drv) { g_npcsigdropped++; return; }
        }
    }
    /* shells go in one by one at the peer's pace: the avatar's own magazine is often full, its weapon ended the reload after
     * the first shell. Own orders count again when the peer has been silent for 2.5 s */
    if (drv == g_sig_avdrv && !g_sig_inrx && (hash == 0x4B4399E4u || hash == 0x414979CBu) && g_sig_rl_t && GetTickCount() - g_sig_rl_t < 2500) { g_sig_dropped++; return; }
    ((void (__attribute__((thiscall)) *)(void *, unsigned))g_sig_orig)(drv, hash);
}
static void sig_install(void)
{
    /* 29DA10: mov eax,[esp+4]; cmp eax,[10E2C55C] (10 bytes, both position independent), then push edi */
    static const BYTE pro[10] = { 0x8B, 0x44, 0x24, 0x04, 0x3B, 0x05, 0x5C, 0xC5, 0xE2, 0x10 };
    if (g_sig_orig) return;
    if (memcmp(g_base + 0x29DA10, pro, sizeof pro)) { logf_("sig: unexpected bytes at 29DA10, no signal hook"); return; }
    g_sig_orig = make_detour(g_base + 0x29DA10, 10, (void *)sig_hook, 1);
    logf_("sig: signal hook on 29DA10 installed");
}
static void *pawn_driver(unsigned long long id)
{
    BYTE *pw = id ? pawn_comp_of(id) : NULL;
    return pw ? ((void *(__attribute__((thiscall)) *)(void *))(*(void ***)pw)[0x78 / 4])(pw) : NULL;
}
static int sig_listed(const unsigned *l, int n, unsigned h)
{
    int i;
    for (i = 0; i < n; i++) if (l[i] == h) return 1;
    return 0;
}
static void sig_send(void)
{
    SigPkt k;
    k.magic = SIG_MAGIC; k.seq = g_sig_seq; k.n = g_sig_seq < SIG_N ? g_sig_seq : SIG_N;
    memcpy(k.hash, g_sig_hist + (SIG_N - k.n), k.n * 4);
    memset(k.hash + k.n, 0, (SIG_N - k.n) * 4);
    sendto(g_ns, (char *)&k, sizeof k, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    g_sig_tx++;
}
static void sig_push(unsigned h, DWORD now)
{
    memmove(g_sig_hist, g_sig_hist + 1, (SIG_N - 1) * 4);
    g_sig_hist[SIG_N - 1] = h; g_sig_seq++; g_sig_new_t = now;
    sig_send(); g_sig_sent_t = now;
}
/* ---- malaria attack on the avatar. The third-person clips are longer than the player's (15.5 s each against 8.2 s down
 * and 5.3 s healing), so falling ends at 6.8 s, on all fours. The state after it (all fours, looped) is the only one that
 * takes the pill: a pill that comes earlier waits for it. Both healing clips (ground 4fa, standing arms 4f9) have four
 * variants chosen by animation variable 0x4E, the number of pills left (D+6A6F10): 3, 2, 1 or anything else. 0 on the avatar: the "else"
 * ground clip is 15.5 s of an empty bottle (stands, falls, shakes it, falls over). 1 (6.47 s), 2 and 3 (6.3 s) take the pill:
 * all fours, one knee, hand to the mouth, up. An event of the clip between 0.3 and 0.6 s puts the
 * bottle into the hand, so it starts at 0.3 s (from 0.9 s the hand was empty) and is over 0.7 s after the player's. ---- */
#define SIG_MAL_PILL 0x7C95F3D8u
#define SIG_MAL_ATTACK 0x34860AD4u
#define SIG_MAL_OVER 0x3774F289u      /* ours, not the game's: the peer is out of its attack, with a pill or without */
#define ANIM_MAL_IN 0x8F16201Cu       /* CGOStateAnim animStateID (+0x68) = CRC32 of pawn_generic_malaria_attack_in (lower case) */
#define ANIM_MAL_LOOP 0x74FDE87Du     /* .._attack */
#define ANIM_MAL_HEAL 0x8D073684u     /* .._healground */
#define ANIM_MAL_STAND 0x1FFCC849u    /* .._heal: the pill taken standing, arms only (layer 1, +0x6C) */
static DWORD g_mal_pill_t;            /* the peer took a pill, the avatar not yet */
static DWORD g_mal_take_t;            /* the avatar was told to take a pill */
static int g_mal_over, g_mal_body = -1;
static BYTE *pawn_state_by_id(unsigned long long id)
{
    void *hd = NULL;
    BYTE *obj = id ? entity_obj(id, &hd) : NULL, *st = obj ? pawn_state_of(obj) : NULL;
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    return st;
}
static unsigned mal_anim(const BYTE *st)
{
    unsigned a;
    if (!st || IsBadReadPtr(st, 0x94) || *(unsigned *)st != (unsigned)(g_base + 0xF482C0)) return 0;
    a = *(unsigned *)(st + 0x68);
    return a == ANIM_MAL_IN || a == ANIM_MAL_LOOP || a == ANIM_MAL_HEAL ? a : 0;
}
/* end an animation state now: FUN_102ce420 counts by the length (+0x58, here the clip's) unless +0x61 is set, so the next
 * update counts it as played once and it takes its normal way out, with its end events */
static void state_finish(BYTE *st)
{
    if (IsBadWritePtr(st, 0x94)) return;
    *(float *)(st + 0x58) = 0.001f; st[0x61] = 0;
}
/* body move state (layer 0) at once, from the given second of its clip. Without the force flag the old clip runs to its end
 * first: xIdle asks for the normal one that way, and the avatar fell to its knees again with its weapon up */
static void mal_body_back(BYTE *obj, int ms, float from)
{
    const unsigned *v = npc_animvars(obj);
    int cur = v ? *(const int *)((const BYTE *)v - 0x10 + 0x220) : -1;
    BYTE *ac = ((BYTE *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDF190));
    if (g_siglog) logf_("mal: avatar body %x -> %x from %.2f s", cur, ms < 0 ? cur : ms, from);
    if (ms < 0) ms = cur;
    if (ac && ms >= 0 && g_mal_force) ((void (__attribute__((thiscall)) *)(void *, int, int, int, float))(g_base + 0x51F500))(ac, ms, 0, 1, from);
}
/* move state id by name (FUN_1051f4c0): the manager [[Dunia+16055F4]+0xE3E0] is keyed by the CRC32 of the lower-case name; -1 = unknown */
static int ms_id_of(const char *name)
{
    unsigned c = 0xFFFFFFFFu; int k;
    for (; *name; name++) for (c ^= (BYTE)tolower((BYTE)*name), k = 0; k < 8; k++) c = c & 1 ? c >> 1 ^ 0xEDB88320u : c >> 1;
    c = ~c;
    return ((int (*)(unsigned *))(g_base + 0x51F4C0))(&c);
}
static unsigned name_crc(const char *name)
{
    unsigned c = 0xFFFFFFFFu; int k;
    for (; *name; name++) for (c ^= (BYTE)tolower((BYTE)*name), k = 0; k < 8; k++) c = c & 1 ? c >> 1 ^ 0xEDB88320u : c >> 1;
    return ~c;
}
/* make sure a pawn holds a movement (CMovementResource, by name) and its clips: 1 = loaded */
static int ent_movement(BYTE *obj, const char *name)
{
    BYTE *k = obj ? dep_container(obj) : NULL, *r;
    unsigned rid = name_crc(name);
    if (!k && g_net_id) {       /* the avatar has no container of its own: our player's keeps the clips loaded */
        void *hd = NULL;
        BYTE *me = entity_obj(g_net_id, &hd);
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        k = me ? dep_container(me) : NULL;
    }
    if (!k) return 0;
    r = ((BYTE *(__attribute__((thiscall)) *)(void *, unsigned *))(*(void ***)k)[0x48 / 4])(k, &rid);
    if (!r) {
        ((void (*)(unsigned *, void *))(g_base + 0x520A60))(&rid, k);
        r = ((BYTE *(__attribute__((thiscall)) *)(void *, unsigned *))(*(void ***)k)[0x48 / 4])(k, &rid);
        logf_("movement %s added: %s", name, r ? "yes" : "NO");
    }
    return r && ((char (__attribute__((thiscall)) *)(void *))(*(void ***)r)[6])(r);
}
static int ent_ms(unsigned long long eid, const char *name, int layer, int force, float from)
{
    void *hd = NULL;
    BYTE *obj = eid ? entity_obj(eid, &hd) : NULL, *ac;
    int id = ms_id_of(name), ld;
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    ac = obj ? ((BYTE *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDF190)) : NULL;
    ld = ent_movement(obj, name);
    logf_("entms %s -> %x loaded %d layer %d force %d from %.2f%s", name, id, ld, layer, force, from, ac ? "" : " (no entity)");
    if (ac && id >= 0) ((void (__attribute__((thiscall)) *)(void *, int, int, int, float))(g_base + 0x51F500))(ac, id, layer, force, from);
    return ld;
}
static void avatar_ms(const char *name, int layer, int force, float from)
{
    void *hd = NULL;
    BYTE *obj = g_av_id ? entity_obj(g_av_id, &hd) : NULL, *ac;
    int id = ms_id_of(name);
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    ac = obj ? ((BYTE *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDF190)) : NULL;
    logf_("avms %s -> %x layer %d force %d from %.2f%s", name, id, layer, force, from, ac ? "" : " (no avatar)");
    if (ac && id >= 0) ((void (__attribute__((thiscall)) *)(void *, int, int, int, float))(g_base + 0x51F500))(ac, id, layer, force, from);
}
/* The clips of a package, from the clip trees of all move states (manager [[Dunia+16055F4]+0xE3E0], objects +0x38, count +0x3C;
 * first node +0x10, next list +0x1C; node: next +8, clip node or sub list +0x10; clip node (vtables E36AE8, E37938): clip id
 * +0x38, package id +0x3C) */
#define PKG_CLIPS 256
static void pkg_walk(BYTE *n, unsigned pkg, unsigned *ids, int *cnt, int depth)
{
    int guard, k;
    for (guard = 0; n && guard < 512 && !IsBadReadPtr(n, 0x40); n = *(BYTE **)(n + 8), guard++) {
        unsigned vt = *(unsigned *)n - (unsigned)g_base;
        if (vt == 0xE36AE8 || vt == 0xE37938) {
            unsigned id = *(unsigned *)(n + 0x38);
            if (*(unsigned *)(n + 0x3C) != pkg) continue;
            for (k = 0; k < *cnt && ids[k] != id; k++) ;
            if (k == *cnt && *cnt < PKG_CLIPS) ids[(*cnt)++] = id;
        } else if (depth < 12) pkg_walk(*(BYTE **)(n + 0x10), pkg, ids, cnt, depth + 1);
    }
}
/* Two-person clips (syns_ / synm_): one model is bound to the other and the pair of clips drives both. The game: cinematic
 * beautifier FUN_1009ed00 reads the partner from blackboard key 4E9D49D7, FUN_10153da0 binds both ways. Bind = FUN_10493b30
 * (thiscall model, partner model), free = FUN_10493b50(model); model = *(comp FDF918 + 0x160) */
static BYTE *ent_model(unsigned long long id)
{
    void *hd = NULL;
    BYTE *obj = id ? entity_obj(id, &hd) : NULL, *c;
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    c = obj ? ((BYTE *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDF918)) : NULL;
    return c && !IsBadReadPtr(c + 0x160, 4) ? *(BYTE **)(c + 0x160) : NULL;
}
/* 0 free, 1 the avatar follows our player, 2 both ways, 3 our player follows the avatar */
static void pair_link(int on)
{
    typedef void (__attribute__((thiscall)) *bind_t)(void *model, void *other);
    typedef void (__attribute__((thiscall)) *free_t)(void *model);
    BYTE *av = ent_model(g_av_id), *me = ent_model(g_net_id);
    logf_("pair: %d, avatar model %p, ours %p", on, av, me);
    if (!av || !me) return;
    { void **v = **(void ****)(me + 0x2C); logf_("pair: model %x, +2C %x, bind %x, free %x", (unsigned)((BYTE *)*(void **)me - g_base), (unsigned)((BYTE *)v - g_base), (unsigned)((BYTE *)v[0x60 / 4] - g_base), (unsigned)((BYTE *)v[0x64 / 4] - g_base)); }
    /* as in FUN_1076e0a0: the leader (player) names the partner, the partner names nobody */
    pawn_bb_set_u64(g_av_id, 0x4E9D49D7u, on == 1 || on == 2 ? g_net_id : ~0ULL);
    pawn_bb_set_u64(g_net_id, 0x4E9D49D7u, on >= 2 ? g_av_id : ~0ULL);
    if (!on) { ((free_t)(g_base + 0x493B50))(av); ((free_t)(g_base + 0x493B50))(me); return; }
    if (on != 3) ((bind_t)(g_base + 0x493B30))(av, me);
    if (on != 1) ((bind_t)(g_base + 0x493B30))(me, av);
}
/* mstree <movement>: the clip tree of a move state, raw (research: by which variable a clip is chosen) */
static void ms_walk(BYTE *n, int depth)
{
    int guard, k;
    for (guard = 0; n && guard < 64 && !IsBadReadPtr(n, 0x40); n = *(BYTE **)(n + 8), guard++) {
        char l[220]; int len = 0;
        unsigned vt = *(unsigned *)n - (unsigned)g_base;
        for (k = 0; k < 16; k++) len += snprintf(l + len, sizeof l - len, " %x", *(unsigned *)(n + 4 * k));
        logf_("mstree %*s%x:%s", depth * 2, "", vt, l);
        if (vt != 0xE36AE8 && vt != 0xE37938 && depth < 8) ms_walk(*(BYTE **)(n + 0x10), depth + 1);
    }
}
static void ms_tree(const char *name)
{
    BYTE *g = *(BYTE **)(g_base + 0x16055F4), *m = g ? *(BYTE **)(g + 0xE3E0) : NULL, **o = m ? *(BYTE ***)(m + 0x38) : NULL;
    int id = ms_id_of(name);
    logf_("mstree %s = %x", name, id);
    if (!o || id < 0 || id >= (int)*(unsigned *)(m + 0x3C) || IsBadReadPtr(o[id], 0x20)) return;
    hexdump_(o[id], 0x40);
    ms_walk(*(BYTE **)(o[id] + 0x10), 1);
}
/* The campaign's dependency table does not list the clips of "multiplayer", so the package comes up empty: add them (the clip id
 * is the hash of its file, all are in worlds.fat, 0.6 MB). Package vf+0x60 adds a child and loads it */
static int pkg_fill(BYTE *pk, unsigned pkg, void *mgr)
{
    unsigned ids[PKG_CLIPS], n, i;
    BYTE *g = *(BYTE **)(g_base + 0x16055F4), *m = g ? *(BYTE **)(g + 0xE3E0) : NULL, **o = m ? *(BYTE ***)(m + 0x38) : NULL;
    int cnt = 0, k, added = 0;
    if (!o || (n = *(unsigned *)(m + 0x3C)) > 8192 || IsBadReadPtr(o, n * 4)) return 0;
    for (i = 0; i < n; i++) {
        BYTE *alt;
        if (!o[i] || IsBadReadPtr(o[i], 0x20)) continue;
        pkg_walk(*(BYTE **)(o[i] + 0x10), pkg, ids, &cnt, 0);
        alt = *(BYTE **)(o[i] + 0x1C);
        if (alt && !IsBadReadPtr(alt, 0x20)) pkg_walk(*(BYTE **)(alt + 0x10), pkg, ids, &cnt, 0);
    }
    ((void *(*)(void))(g_base + 0x5A4A0))();                  /* type CAnimationResource, its factory key at FDF09C */
    for (k = 0; k < cnt; k++) {
        BYTE *c = ((BYTE *(__attribute__((thiscall)) *)(void *, unsigned *))(g_base + 0x298DB0))(mgr, &ids[k]);
        if (!c) c = ((BYTE *(__attribute__((thiscall)) *)(void *, unsigned *, void *))(g_base + 0x298EC0))(mgr, &ids[k], (void *)(g_base + 0xFDF09C));
        if (!c) continue;
        ((void (__attribute__((thiscall)) *)(void *, void *))(*(void ***)pk)[0x60 / 4])(pk, c);
        added++;
    }
    return added;
}
/* Animation packages (CAnimationPackageResource) the avatar needs and the campaign does not keep loaded:
 * "malaria" (4f6, 4f7, 4f9): unloaded when our own player's attack is over; the avatar then stood through the peer's attack.
 * "multiplayer": the third-person clips of multiplayer players (animation variable 0x0D = 1), never loaded in the campaign. A
 * state without its clip has no length and never ends: that froze the avatar at the syringe.
 * We hold a reference and a load count of our own. FUN_100788e0(manager, &handle, &id) finds or creates one (+1 reference) */
static const struct { unsigned id; const char *name; } g_keep_pkg[] = { { 0xB2021990u, "malaria" }, { 0x451F1B25u, "multiplayer" }, { 0x55C9CA5Bu, "buddydown" } };
#define KEEP_PKGS ((int)(sizeof g_keep_pkg / sizeof *g_keep_pkg))
static int g_keeppkg = 7;             /* keeppkg <bits>: which of them (before the avatar appears) */
static void keep_packages(DWORD now)
{
    static BYTE *pk[KEEP_PKGS];
    static int done[KEEP_PKGS];
    static DWORD lt;
    void *mgr = *(void **)(g_base + 0x1606294);
    int i;
    if (!mgr || now - lt < 500) return;
    lt = now;
    for (i = 0; i < KEEP_PKGS; i++) {
        unsigned id = g_keep_pkg[i].id;
        void *h[2] = { NULL, NULL };
        if (!(g_keeppkg >> i & 1)) continue;
        /* looked up again each time: a load may have emptied the manager */
        if (!pk[i] || ((BYTE *(__attribute__((thiscall)) *)(void *, unsigned *))(g_base + 0x298DB0))(mgr, &id) != pk[i]) {
            ((void *(__attribute__((thiscall)) *)(void *, void **, unsigned *))(g_base + 0x788E0))(mgr, h, &id);
            done[i] = 0;
            if (!(pk[i] = (BYTE *)h[0])) continue;
            ((void (__attribute__((thiscall)) *)(void *))(*(void ***)pk[i])[8 / 4])(pk[i]);       /* load count + 1 */
            if (!*(unsigned *)(pk[i] + 0x2C)) logf_("anim package %s was empty, %d clips added", g_keep_pkg[i].name, pkg_fill(pk[i], id, mgr));
        }
        if (!done[i] && ((char (__attribute__((thiscall)) *)(void *))(*(void ***)pk[i])[0x18 / 4])(pk[i])) {
            done[i] = 1; logf_("anim package %s loaded, %u clips", g_keep_pkg[i].name, *(unsigned *)(pk[i] + 0x2C));
        }
    }
}
static void mal_avatar_tick(DWORD now)
{
    static BYTE *ls;
    static unsigned la;
    static DWORD lt, back_t;
    static int shown;
    BYTE *st = g_av_id ? pawn_state_by_id(g_av_id) : NULL, *pw;
    unsigned a = mal_anim(st);
    if (g_av_id) keep_packages(now);
    {
        void *hd = NULL;
        BYTE *obj = g_av_id ? entity_obj(g_av_id, &hd) : NULL;
        unsigned *v = obj ? npc_animvars(obj) : NULL;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        /* only for the pill itself: the falling clip reads the same variable */
        if (v) v[0x4E] = a == ANIM_MAL_HEAL || (g_mal_take_t && (int)(now - g_mal_take_t) < 7000) ? (unsigned)g_mal_pills : 0;
        if ((a == ANIM_MAL_IN && now - lt < 1000) || (g_mal_take_t && (int)(now - g_mal_take_t) >= 7000)) g_mal_take_t = 0;
    }
    if (st != ls || a != la) {
        if (g_siglog && (a || la)) logf_("mal: avatar %08x -> %08x after %lu ms", la, a, (unsigned long)(now - lt));
        if (la && !a && st) back_t = now | 1;
        /* the body clip again, with the force flag and our start time. Falling lasts at least 7 s whatever clip it got its
         * length from (5.3 s seen), the cut at 6.8 s below ends it */
        if (a) {
            void *hd = NULL;
            BYTE *obj = entity_obj(g_av_id, &hd);
            if (hd) (*(int *)((BYTE *)hd + 8))--;
            if (obj) mal_body_back(obj, -1, a == ANIM_MAL_HEAL ? g_mal_seek : 0.0f);
            if (a == ANIM_MAL_IN && !IsBadWritePtr(st, 0x94) && *(float *)(st + 0x58) < 7.0f) *(float *)(st + 0x58) = 7.0f;
        }
        shown = 0;
        ls = st; la = a; lt = now;
    }
    if (st && !a) {
        void *hd = NULL;
        BYTE *obj = entity_obj(g_av_id, &hd);
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (obj && !back_t) { const unsigned *v = npc_animvars(obj); int c = v ? *(const int *)((const BYTE *)v - 0x10 + 0x220) : -1; if (c >= 0) g_mal_body = c; }
        else if (obj && (int)(now - back_t) > 50) { mal_body_back(obj, g_mal_body, 0.0f); back_t = 0; }
    }
    {
        /* the pill taken standing without its clip (package not loaded): the state has no length and never ends, empty hands for
         * good. So end it */
        static DWORD nt;
        int none = st && !a && !IsBadReadPtr(st, 0x94) && *(unsigned *)st == (unsigned)(g_base + 0xF482C0)
                   && *(unsigned *)(st + 0x6C) == ANIM_MAL_STAND && *(float *)(st + 0x58) <= 0.0f;
        if (!none) nt = 0;
        else if (!nt) nt = now | 1;
        else if ((int)(now - nt) > 150) { state_finish(st); nt = 0; logf_("mal: no clip for the standing pill"); }
    }
    if (g_mal_pill_t && (int)(now - g_mal_pill_t) > 5000) g_mal_pill_t = 0;
    if (!a) { g_mal_over = 0; return; }
    if (a == ANIM_MAL_IN) { if (now - lt > 6800 || g_mal_pill_t || g_mal_over) state_finish(st); }
    else if (a == ANIM_MAL_HEAL) {
        g_mal_pill_t = 0;
        if (!shown && now - lt > 300) { shown = 1; logf_("mal: avatar healing lasts %.2f s", *(float *)(st + 0x58)); }
        /* late (it waited for the pill, or the signal was lost): cut short only when the peer already walks */
        if ((g_mal_cut && now - lt > g_mal_cut) || (g_mal_over && g_av_vel[0] * g_av_vel[0] + g_av_vel[1] * g_av_vel[1] > 1.0f)) state_finish(st);
    }
    else if ((g_mal_pill_t || g_mal_over) && state_takes(st, SIG_MAL_PILL) && (pw = pawn_comp_of(g_av_id))) {
        if (!g_mal_take_t) g_mal_take_t = now | 1;      /* the variable first, the clip is chosen on the next frame */
        else pawn_state_event(pw, SIG_MAL_PILL);
    }
}
/* our own player left its attack: tell the peer, a death or a reload sends no signal of its own */
static void mal_player_tick(DWORD now)
{
    static int in;
    int m = mal_anim(player_ready(g_net_id) ? pawn_state_by_id(g_net_id) : NULL) != 0;
    if (in && !m && g_sigsync) { sig_push(SIG_MAL_OVER, now); if (g_siglog) logf_("mal: our attack is over -> peer"); }
    in = m;
}
static void sig_rx(const SigPkt *k)
{
    unsigned i, s0;
    BYTE *pw;
    if (k->n > SIG_N || k->seq < k->n) return;
    if (k->seq < g_sig_rx_seq) g_sig_rx_seq = 0;          /* the peer's probe restarted */
    if (k->seq == g_sig_rx_seq) return;
    pw = g_av_id ? pawn_comp_of(g_av_id) : NULL;
    s0 = k->seq - k->n + 1;
    for (i = 0; i < k->n; i++) {
        if (s0 + i <= g_sig_rx_seq) continue;
        g_sig_rx++;
        if (g_siglog) logf_("sig: avatar <- %08x (seq %u)%s, own reload signals dropped %u", k->hash[i], s0 + i, pw ? "" : ", no avatar", g_sig_dropped);
        if (k->hash[i] == 0x3F456FDFu || k->hash[i] == 0x414979CBu) g_sig_rl_t = GetTickCount() | 1;
        else if (k->hash[i] == 0x4B4399E4u || k->hash[i] == 0x78D1783Du) g_sig_rl_t = 0;
        if (k->hash[i] == SIG_MAL_OVER) { g_mal_over = 1; continue; }
        if (k->hash[i] == SIG_MAL_PILL && mal_anim(pw ? pawn_state_by_id(g_av_id) : NULL)) { g_mal_pill_t = GetTickCount() | 1; continue; }
        if (k->hash[i] == SIG_MAL_PILL) g_mal_take_t = GetTickCount() | 1;      /* standing: put the weapon away first, then the pill */
        g_sig_inrx = 1;
        if (pw) pawn_state_event(pw, k->hash[i]);
        g_sig_inrx = 0;
    }
    g_sig_rx_seq = k->seq;
}
/* ---- NPC reactions (NRE1). The host's NPCs react only to the host's player: bump and aim detection never ran for
 * the avatar. The joiner's puppets still run that part of their AI against the joiner's own player (start_aimedat:
 * hands up, start_shoved / shove_player, the player gets player_pushed). So the joiner forwards those signals of a
 * puppet to the host, which passes them to the real NPC; its animation then comes back to the joiner with NANM. ---- */
#define NRE_MAGIC 0x3145524Eu      /* "NRE1" */
typedef struct { unsigned magic, seq; unsigned long long id; unsigned hash, pad; } NpcReactPkt;
static unsigned g_nre_seq, g_nre_rx_seq, g_nre_tx, g_nre_rx;
static int g_nresync = 1;
static struct { unsigned long long id; DWORD aimed; } g_nre_aim[16];
static int nre_forwarded(unsigned h)
{
    /* start_aimedat, stop_aimedat, shove_player, start_shoved, start_charged */
    return h == 0x6699A29Cu || h == 0x3183E869u || h == 0x050EEBF3u || h == 0x3E95BCC4u || h == 0x49F9890Eu;
}
static void nre_send(unsigned long long id, unsigned h)
{
    NpcReactPkt k = { NRE_MAGIC, ++g_nre_seq, id, h, 0 };
    int i;
    for (i = 0; i < 2; i++) sendto(g_ns, (char *)&k, sizeof k, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    g_nre_tx++;
}
/* ---- NPC behaviour signals (NSG1): every signal the host's AI gives a synced NPC's agent (smart terrain: sitting,
 * drinking, smoking - start_smart_terrain / loop_ / stop_ ...; gestures; talks) goes to the joiner, which gives it to
 * its puppet's agent the same way (FUN_109ff990). Reactions to players (NRE1 set) are left out: the joiner's own
 * puppet AI makes those for its player. ---- */
#define NSG_MAGIC 0x3147534Eu      /* "NSG1" */
typedef struct { unsigned magic, seq; unsigned long long id; unsigned hash, pad; } NpcSigPkt;
static unsigned g_nsg_seq, g_nsg_rx_seq, g_nsg_tx, g_nsg_rx;
static void nsg_host_signal(void *drv, unsigned h)
{
    int i;
    NpcSigPkt k;
    if (!nsg_npc_drv(drv) || nre_forwarded(h) || h == 0xCAEAB4BEu) return;
    for (i = 0; i < 64; i++) if (g_nagent[i].drv == drv && g_nagent[i].id) break;
    if (i == 64) return;
    k.magic = NSG_MAGIC; k.seq = ++g_nsg_seq; k.id = g_nagent[i].id; k.hash = h; k.pad = 0;
    sendto(g_ns, (char *)&k, sizeof k, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    sendto(g_ns, (char *)&k, sizeof k, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    if (++g_nsg_tx <= 300 || g_siglog) logf_("nsg: NPC %llu got %08x from our AI -> joiner", k.id, h);
}
static void nsg_rx(const NpcSigPkt *k)
{
    int j;
    BYTE *ag = NULL;
    if (k->seq < g_nsg_rx_seq) g_nsg_rx_seq = 0;
    if (k->seq == g_nsg_rx_seq) return;
    g_nsg_rx_seq = k->seq;
    if (!g_nsgsync || g_npc_role != 2) return;
    g_nsg_rx++;
    for (j = 0; j < g_np_n; j++)
        if (g_np[j].id == k->id && g_np[j].agent && !IsBadReadPtr(g_np[j].agent, 8) && *(unsigned *)g_np[j].agent == (unsigned)(g_base + 0xEC5078)) {
            ag = g_np[j].agent; break;
        }
    if (ag) { unsigned h = k->hash; ((void (__attribute__((thiscall)) *)(void *, unsigned *))(g_base + 0x9FF990))(ag, &h); }
    if (g_nsg_rx <= 300 || g_siglog) logf_("nsg: host NPC %llu got %08x -> %s", k->id, k->hash, ag ? "our puppet's agent" : "no puppet agent here");
}
/* joiner: a puppet got a reaction signal from its own AI */
static void nre_puppet_signal(void *drv, unsigned h)
{
    int j, k, slot = -1;
    if (!g_nresync || g_npc_role != 2 || !nre_forwarded(h)) return;
    for (j = 0; j < g_np_n; j++) {
        BYTE *pc = g_np[j].id ? pawn_comp_of(g_np[j].lid ? g_np[j].lid : g_np[j].id) : NULL;
        if (pc && ((void *(__attribute__((thiscall)) *)(void *))(*(void ***)pc)[0x78 / 4])(pc) == drv) break;
    }
    if (j == g_np_n) return;
    /* stop_aimedat comes for every NPC all the time: only after a start_aimedat we sent */
    for (k = 0; k < 16; k++) if (g_nre_aim[k].id == g_np[j].id) break;
    if (h == 0x3183E869u && (k == 16 || !g_nre_aim[k].aimed)) return;
    if (h == 0x6699A29Cu || h == 0x3183E869u) {
        if (k == 16) for (k = 0; k < 16; k++) if (!g_nre_aim[k].aimed) { slot = k; break; }
        if (k == 16) k = slot;
        if (k >= 0 && k < 16) { g_nre_aim[k].id = g_np[j].id; g_nre_aim[k].aimed = h == 0x6699A29Cu ? GetTickCount() | 1 : 0; }
    }
    /* with npcsigdrop 0 the puppet plays its own reaction, which the host's anim vars would overwrite every frame: hold
     * them back meanwhile (hands up until stop_aimedat, at most 15 s; a shove 2.5 s) */
    if (j < 64 && !g_npcsigdrop) g_np_react[j] = h == 0x3183E869u ? 0 : (GetTickCount() + (h == 0x6699A29Cu ? 15000 : 2500)) | 1;
    logf_("nre: puppet %llu got %08x from its AI -> host", g_np[j].id, h);
    nre_send(g_np[j].id, h);
}
/* host: the joiner's player provoked our NPC */
static void nre_rx(const NpcReactPkt *k)
{
    BYTE *pc;
    if (k->seq < g_nre_rx_seq) g_nre_rx_seq = 0;
    if (k->seq == g_nre_rx_seq) return;
    g_nre_rx_seq = k->seq;
    if (!g_nresync || g_npc_role != 1 || !nre_forwarded(k->hash)) return;
    g_nre_rx++;
    /* the Social graph runs on the agent's state driver (agent vf+0x118, what its own AI signals go to through
     * FUN_109ff990), not on the pawn's (vf+0x78): sent to the pawn, nothing moved */
    {
        int i;
        BYTE *ag = NULL;
        for (i = 0; i < 64; i++)
            if (g_nagent[i].id == k->id && g_nagent[i].agent && !IsBadReadPtr(g_nagent[i].agent, 8) &&
                *(unsigned *)g_nagent[i].agent == (unsigned)(g_base + 0xEC5078) && !IsBadReadPtr(*(BYTE **)(g_nagent[i].agent + 4), 16) &&
                **(unsigned long long **)(g_nagent[i].agent + 4) == k->id) { ag = g_nagent[i].agent; break; }
        if (ag) { unsigned h = k->hash; ((void (__attribute__((thiscall)) *)(void *, unsigned *))(g_base + 0x9FF990))(ag, &h); }
        else if ((pc = pawn_comp_of(k->id))) pawn_state_event(pc, k->hash);
        else pc = NULL;
        logf_("nre: the joiner provoked NPC %llu: %08x %s", k->id, k->hash, ag ? "-> its agent" : pc ? "-> its pawn (no agent known)" : "(no such NPC here)");
    }
}

static void sig_tick(DWORD now)
{
    static DWORD drv_t;
    if (!g_sig_orig) sig_install();
    if (!g_unlink_orig) unlink_install();
    if (g_nmssync) { static int gi; if (!gi) { gi = 1; ms_guard_install(); } }
    if (now - drv_t > 500) {
        drv_t = now;
        g_sig_mydrv = player_ready(g_net_id) ? pawn_driver(g_net_id) : NULL;
        g_sig_avdrv = g_av_id ? pawn_driver(g_av_id) : NULL;
    }
    {
        /* the peer switched weapons among the shells: no "end" signal comes, the avatar stayed in the shell cycle and took
         * no other signal (pills). Silent for 2 s: reload_abort, twice a second until it is out */
        static DWORD ab_t;
        if (g_sig_rl_t && g_av_id && now - g_sig_rl_t > 2000 && (int)(now - g_sig_rl_t) > 0 && now - ab_t >= 500) {
            void *hd = NULL;
            BYTE *obj = entity_obj(g_av_id, &hd), *st = obj ? pawn_state_of(obj) : NULL, *pw;
            if (hd) (*(int *)((BYTE *)hd + 8))--;
            ab_t = now;
            if (st && state_takes(st, 0x4B4399E4u) && state_takes(st, 0x78D1783Du)) {
                if ((pw = pawn_comp_of(g_av_id))) pawn_state_event(pw, 0x78D1783Du);
                if (g_siglog) logf_("sig: avatar's shell reload aborted, the peer is silent");
            } else if (st) g_sig_rl_t = 0;
        }
    }
    if (g_siglog && g_av_id) {
        /* which beautifiers drive the avatar (main +0x28, base +0x2C = NetPlayer): logged when they change */
        static unsigned last_m, last_b;
        void *hd = NULL, *bc;
        BYTE *obj = entity_obj(g_av_id, &hd);
        unsigned m = 0, b = 0;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        bc = obj ? ((void *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDEAD4)) : NULL;
        if (bc) {
            if (*(BYTE **)((BYTE *)bc + 0x28)) m = **(unsigned **)((BYTE *)bc + 0x28) - (unsigned)g_base;
            if (*(BYTE **)((BYTE *)bc + 0x2C)) b = **(unsigned **)((BYTE *)bc + 0x2C) - (unsigned)g_base;
        }
        if (m != last_m || b != last_b) { logf_("sig: avatar beautifiers main vt D+%X base vt D+%X", m, b); last_m = m; last_b = b; }
    }
    if (g_siglog && g_av_id) {
        static BYTE *ls;
        static DWORD lt;
        void *hd = NULL;
        BYTE *obj = entity_obj(g_av_id, &hd), *st = obj ? pawn_state_of(obj) : NULL;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (st && st != ls) { logf_("sig: avatar state %p vt %x %s (the one before %lu ms)", st, *(unsigned *)st - (unsigned)g_base,
            state_takes(st, 0x414979CBu) ? "shell begin" : state_takes(st, 0x4B4399E4u) ? "shell cycle" : state_takes(st, 0x121ADE93u) ? "takes startshooting" : state_takes(st, 0xAF41179Bu) ? "idle" : "other", (unsigned long)(now - lt)); ls = st; lt = now; }
    }
    {
        static DWORD pl_t;
        mal_avatar_tick(now); mal_player_tick(now);
        if (g_plylog && now - pl_t >= 2000) { pl_t = now; ply_callers(); }
    }
    while (g_sig_r != g_sig_w) {
        unsigned h = g_sig_ring[g_sig_r & 511].hash, c = g_sig_ring[g_sig_r & 511].caller;
        void *d = g_sig_ring[g_sig_r & 511].drv;
        /* only listed signals: weapon ones (switch, select_*, drawweapon_now, shooting) doubled what the weapon
         * sync already does and the avatar lost its weapon; door / heal graphs are first-person (arm-only animation,
         * cinematic beautifier, "Use Door" on the player's own target) and broke the avatar */
        int mine = d == g_sig_mydrv, tx;
        if (!mine && d != g_sig_avdrv) { nre_puppet_signal(d, h); nsg_host_signal(d, h); }
        tx = mine && (g_sigsync == 1 ? sig_listed(g_sig_allow, g_sig_nallow, h) :
                                                   g_sigsync == 2 && !sig_listed(g_sig_deny, g_sig_ndeny, h));
        g_sig_r++;
        if (g_siglog && (mine || d == g_sig_avdrv || g_siglog >= 3 || sig_watched(h)))
            logf_("sig: %s %08x from D+%X%s", mine ? "me" : d == g_sig_avdrv ? "avatar" : "npc", h, c, tx ? " -> peer" : "");
        else if (g_siglog >= 2 && !mine) {
            static unsigned nother;
            if (++nother <= 400) logf_("sig: other %p %08x from D+%X", d, h, c);
        }
        if (tx && (h == 0x33111508u || h == 0xC4A5E460u || h == 0x9F347422u)) door_target_send();
        if (tx) sig_push(h, now);
    }
    /* UDP can drop one: repeat the last packet twice, 100 ms apart */
    if (g_sig_seq && now - g_sig_new_t < 250 && now - g_sig_sent_t >= 100) { sig_send(); g_sig_sent_t = now; }
}

/* ---- missions (read only so far). CFCXMissionManager, found like the Lua GetFCXMissionManager does (4DBB80 on [1644D74]
 * with the key 1649EBC). Layout: +0x40 act; story missions +0x44 / count +0x48 (0x50 bytes each), faction missions +0x5C / +0x60
 * (0x54), buddy missions +0x88 / +0x8C (0x50); each: +4 act, +8 name (std::string), +0x40 completed; faction missions also
 * +0x44 faction, +0x4C briefing heard, +0x4D accepted, +0x4E subverted; +0x174 what runs now (0 nothing, 1 missions on offer,
 * 2 story, 3 faction, 4 buddy), +0x178 its index. The world script (MASTER_World1) listens to broadcast messages
 * ("LibraryMission_Accepted" and the like) and takes the mission from Globals.MASTER_GameGlobals.AcceptedMissionID.
 * mislog 0|1|2: 1 logs the calls below on both copies, 2 also every connection of the mission scripts. ---- */
typedef struct { void *al; union { char b[16]; const char *p; } u; unsigned len, cap; } GStr;   /* MSVC std::string, 28 bytes */
static void *g_mis_o[16];
static const char *gs_c(const GStr *s)
{
    const char *p;
    if (IsBadReadPtr(s, sizeof *s) || s->len > 200) return "?";
    p = s->cap >= 16 ? s->u.p : s->u.b;
    return IsBadReadPtr(p, s->len + 1) ? "?" : p;
}
static BYTE *mis_mgr(void)
{
    void *o = *(void **)(g_base + 0x1644D74);
    BYTE *m;
    if (!o || !*(int *)(g_base + 0x1649EAC)) return NULL;
    m = ((BYTE *(__attribute__((thiscall)) *)(void *, void *, int))(g_base + 0x4DBB80))(o, g_base + 0x1649EBC, 1);
    return m && !IsBadReadPtr(m, 0x190) ? m : NULL;
}
typedef struct { int ofs, size; const char *kind; } MisArr;
static const MisArr g_mis_arr[3] = { { 0x44, 0x50, "story" }, { 0x5C, 0x54, "faction" }, { 0x88, 0x50, "buddy" } };
static BYTE *mis_entry(BYTE *m, int k, unsigned i)
{
    BYTE *a = *(BYTE **)(m + g_mis_arr[k].ofs);
    unsigned n = *(unsigned *)(m + g_mis_arr[k].ofs + 4);
    return a && i < n && n < 64 && !IsBadReadPtr(a + i * g_mis_arr[k].size, g_mis_arr[k].size) ? a + i * g_mis_arr[k].size : NULL;
}
static void mis_cur(char *b, size_t n)
{
    BYTE *m = mis_mgr(), *e;
    int t = m ? *(int *)(m + 0x174) : 0;
    unsigned i = m ? m[0x178] : 0;
    e = m && t >= 2 && t <= 4 ? mis_entry(m, t - 2, i) : NULL;
    if (!m) snprintf(b, n, "no manager");
    else if (e) snprintf(b, n, "act %d, %s %s", m[0x40], g_mis_arr[t - 2].kind, gs_c((GStr *)(e + 8)));
    else snprintf(b, n, "act %d, %s", m[0x40], t == 1 ? "missions on offer" : t ? "?" : "nothing");
}
static void mis_dump(void)
{
    BYTE *m = mis_mgr(), *e;
    char cur[96], ln[900];
    int k, o;
    unsigned i;
    mis_cur(cur, sizeof cur);
    logf_("mis: now %s", cur);
    for (k = 0; m && k < 3; k++) {
        for (o = 0, i = 0, ln[0] = 0; (e = mis_entry(m, k, i)) && o < (int)sizeof ln - 60; i++)
            o += snprintf(ln + o, sizeof ln - o, " %s:%d%s", gs_c((GStr *)(e + 8)), e[4], e[0x40] ? "+" : "");
        logf_("mis: %s%s", g_mis_arr[k].kind, ln);
    }
    for (i = 0; m && (e = mis_entry(m, 1, i)); i++)
        if (e[0x4C] || e[0x4D] || e[0x4E]) logf_("mis: %s faction %d heard %d accepted %d subverted %d", gs_c((GStr *)(e + 8)), *(int *)(e + 0x44), e[0x4C], e[0x4D], e[0x4E]);
}
static int mis_guest(void);
static void mis_capture(int kind, int a, unsigned x, unsigned long long id, const char *s);
static void mis_epoch_new(void);
static void mis_guest_take(void);
static BYTE *g_dom_mgr;
#define MISLOG(...) do { if (g_mislog) { char cu_[96]; mis_cur(cu_, sizeof cu_); logf_("mis: " __VA_ARGS__); logf_("mis:   (%s)", cu_); } } while (0)
#define MIS_STR_HOOK(fn, i, what) \
static void __attribute__((thiscall)) fn(BYTE *m, GStr s) \
{ int drop_ = mis_guest(); MISLOG(what " %s%s", gs_c(&s), drop_ ? " (our script, dropped)" : ""); if (drop_) return; ((void (__attribute__((thiscall)) *)(BYTE *, GStr))g_mis_o[i])(m, s); }
MIS_STR_HOOK(mis_h_cur, 0, "SetCurrentMission")
MIS_STR_HOOK(mis_h_done, 1, "MissionCompleted")
MIS_STR_HOOK(mis_h_reward, 2, "GiveMissionReward")
MIS_STR_HOOK(mis_h_buddy, 3, "ActivateBuddyMission")
static void __attribute__((thiscall)) mis_h_lib(BYTE *m, unsigned st, GStr s)
{
    MISLOG("SetLibraryMissionState %s %s", st == *(unsigned *)(g_base + 0xF9B9E4) ? "Accepted" : st == *(unsigned *)(g_base + 0xF9B9EC) ? "HeardBriefing" : "Subverted", gs_c(&s));
    if (mis_guest()) return;
    ((void (__attribute__((thiscall)) *)(BYTE *, unsigned, GStr))g_mis_o[4])(m, st, s);
}
static void __attribute__((thiscall)) mis_h_set(BYTE *m, int t, int i)
{
    if (*(int *)(m + 0x174) != t || m[0x178] != (BYTE)i) { MISLOG("state -> %d, index %d (from D+%lx), before:", t, i & 255, (unsigned long)((DWORD)__builtin_return_address(0) - (DWORD)g_base)); }
    if ((DWORD)__builtin_return_address(0) - (DWORD)g_base == 0x752FAF) mis_epoch_new();      /* the manager starts afresh: a load */
    ((void (__attribute__((thiscall)) *)(BYTE *, int, int))g_mis_o[5])(m, t, i);
}
static void __cdecl mis_h_obj(GStr s, int pop)
{
    MISLOG("objective '%s' popup %d", gs_c(&s), pop & 255);
    if (mis_guest()) { logf_("mis:   our script, dropped"); return; }
    mis_capture(3, (pop & 255) != 0, 0, 0, gs_c(&s));
    ((void (__cdecl *)(GStr, int))g_mis_o[6])(s, pop);
}
static void __attribute__((thiscall)) mis_h_push(BYTE *self, const char *sec, const char *type, const char *text, int a, int b, float t)
{
    MISLOG("popup section '%s' type %p text '%s' %.1f s", sec && !IsBadReadPtr(sec, 4) ? sec : "?", type, text && !IsBadReadPtr(text, 4) ? text : "?", t);
    ((void (__attribute__((thiscall)) *)(BYTE *, const char *, const char *, const char *, int, int, float))g_mis_o[7])(self, sec, type, text, a, b, t);
}
static void __attribute__((thiscall)) mis_h_ev(BYTE *self, unsigned lo, unsigned hi, unsigned ev)
{
    int mark = ev == 0x7F9A0D10u || ev == 0x9AA93670u || ev == 0xEEC7CC3Eu;
    g_dom_mgr = self;
    if (!lo && !hi) return;
    if (g_mislog) {
        const char *n = ev == 0x7F9A0D10u ? "map marker on" : ev == 0x9AA93670u ? "map marker off" :
                        ev == 0xEEC7CC3Eu ? "map marker available" : ev == 0x25CABFC2u ? "scene starts" :
                        ev == 0xD1558A5Du ? "scene stops" : NULL;
        unsigned long long id = ((unsigned long long)hi << 32) | lo;
        if (n) logf_("mis: %s: entity %llu", n, id); else if (g_mislog > 1) logf_("mis: event %08x to %llu", ev, id);
    }
    if (mark && mis_guest()) return;
    mis_capture(1, 0, ev, ((unsigned long long)hi << 32) | lo, NULL);
    ((void (__attribute__((thiscall)) *)(BYTE *, unsigned, unsigned, unsigned))g_mis_o[8])(self, lo, hi, ev);
}
static void *__attribute__((thiscall)) mis_h_spawn(BYTE *self, void *out, const char *script)
{
    if (g_mislog) logf_("mis: script starts: %s", script && !IsBadReadPtr(script, 4) ? script : "?");
    return ((void *(__attribute__((thiscall)) *)(BYTE *, void *, const char *))g_mis_o[9])(self, out, script);
}
static void __attribute__((thiscall)) mis_h_dia(BYTE *c, int n)
{
    MISLOG("diamonds %+d (from D+%lx)", n, (unsigned long)((DWORD)__builtin_return_address(0) - (DWORD)g_base));
    ((void (__attribute__((thiscall)) *)(BYTE *, int))g_mis_o[10])(c, n);
}
static void __attribute__((thiscall)) mis_h_trace(BYTE *self, const char *doc, const char *from, const char *to, void *a, void *b)
{
    if (g_mislog > 1) { const char *d = doc ? strrchr(doc, '@') : NULL; logf_("mis: %.40s: %s -> %s", d ? d : "", from ? from : "", to ? to : ""); }
    ((void (__attribute__((thiscall)) *)(BYTE *, const char *, const char *, const char *, void *, void *))g_mis_o[11])(self, doc, from, to, a, b);
}
static BYTE *g_lay_mgr, *g_lay_last;
static void lay_hook(BYTE *o);
static void *__attribute__((thiscall)) mis_h_layer(BYTE *self, const char *name)
{
    void *r = ((void *(__attribute__((thiscall)) *)(BYTE *, const char *))g_mis_o[12])(self, name);
    g_lay_mgr = self; g_lay_last = r;
    if (r) lay_hook(r);
    if (name && !IsBadReadPtr(name, 2) && !strcmp(name, "x")) return r;
    if (g_mislog) logf_("mis: layer %s asked for (%s)", name && !IsBadReadPtr(name, 4) ? name : "?", r ? "found" : "not found");
    return r;
}
/* Lua natives (cdecl, one string argument) */
static int __cdecl mis_h_bcast(void *L)
{
    const char *s = o_gettop(L) >= 2 ? lua_checklstr_(L, 2, NULL) : NULL;
    if (g_mislog) logf_("mis: broadcast %s", s ? s : "?");
    if (s && mis_guest() && strstr(s, "ission") && (strstr(s, "Accepted") || strstr(s, "Completed"))) {
        logf_("mis:   our script, dropped");
        if (!strcmp(s, "LibraryMission_Accepted")) mis_guest_take();
        return 0;
    }
    return ((int (__cdecl *)(void *))g_mis_o[13])(L);
}
static int __cdecl mis_h_amap(void *L)
{
    const char *s = o_gettop(L) >= 1 ? lua_checklstr_(L, 1, NULL) : NULL;
    if (g_mislog) logf_("mis: player controls -> %s", s ? s : "?");
    return ((int (__cdecl *)(void *))g_mis_o[14])(L);
}
static void mis_install(void)
{
    static const struct { unsigned rva; int n; void *h; BYTE pro[8]; } t[] = {
        { 0x751390, 5, (void *)mis_h_cur, { 0x51, 0x8B, 0x44, 0x24, 0x08 } }, { 0x7532A0, 5, (void *)mis_h_done, { 0x83, 0xEC, 0x5C, 0x53, 0x55 } },
        { 0x7509F0, 5, (void *)mis_h_reward, { 0x83, 0xEC, 0x08, 0x53, 0x55 } }, { 0x750900, 5, (void *)mis_h_buddy, { 0x51, 0x8B, 0x44, 0x24, 0x08 } },
        { 0x754170, 6, (void *)mis_h_lib, { 0x51, 0x53, 0x55, 0x56, 0x8B, 0xF1 } }, { 0x751200, 7, (void *)mis_h_set, { 0x83, 0xEC, 0x54, 0x8B, 0x44, 0x24, 0x58 } },
        { 0x724950, 5, (void *)mis_h_obj, { 0x83, 0xEC, 0x38, 0x53, 0x55 } }, { 0x686080, 5, (void *)mis_h_push, { 0x83, 0xEC, 0x58, 0x53, 0x55 } },
        { 0x5C48B0, 8, (void *)mis_h_ev, { 0x83, 0xEC, 0x2C, 0x53, 0x8B, 0x5C, 0x24, 0x38 } }, { 0x5C4660, 5, (void *)mis_h_spawn, { 0x83, 0xEC, 0x28, 0x53, 0x55 } },
        { 0x66B660, 6, (void *)mis_h_dia, { 0x51, 0xA1, 0xE4, 0x9F, 0x64, 0x11 } }, { 0x5C26C0, 7, (void *)mis_h_trace, { 0x83, 0x3D, 0x34, 0xE1, 0xFE, 0x10, 0x00 } },
        { 0x1E44E0, 7, (void *)mis_h_layer, { 0x8B, 0x44, 0x24, 0x04, 0x56, 0x8B, 0xF1 } }, { 0x55E270, 9, (void *)mis_h_bcast, { 0x8B, 0x44, 0x24, 0x04, 0x68, 0xF0, 0xDF, 0x55 } },
        { 0x58FA50, 5, (void *)mis_h_amap, { 0x56, 0x8B, 0x74, 0x24, 0x08 } } };
    static int done;
    int i, ok = 0;
    if (done) return;
    done = 1;
    for (i = 0; i < (int)(sizeof t / sizeof t[0]); i++) {
        if (memcmp(g_base + t[i].rva, t[i].pro, t[i].n > 8 ? 8 : t[i].n)) { logf_("mis: unexpected bytes at %x, no hook", t[i].rva); continue; }
        g_mis_o[i] = make_detour(g_base + t[i].rva, t[i].n, t[i].h, 1); ok++;
    }
    logf_("mis: %d mission hooks installed", ok);
}

/* ---- mission sync (MIS1 host -> joiner, MAK1 back). Only the host's mission scripts count: what they do to the world is
 * recorded as a numbered list of effects, and the joiner applies the same effects without running a script (missync 0|1).
 * Effects: registered events to entities (map markers, doors, pickups, triggers: both copies have the same entity ids),
 * mission layers, the objective and the whole mission table. What the joiner's own scripts try to do to missions is dropped;
 * a faction mission accepted there becomes a request. The diamonds are one wallet: the host's count rules, the joiner reports
 * what it earned or spent as a running sum, so nothing is counted twice however often a packet is repeated. ---- */
#define MIS_MAGIC 0x3153494Du      /* "MIS1" */
#define MAK_MAGIC 0x314B414Du      /* "MAK1" */
#define ME_NONE 0
#define ME_EVENT 1                 /* x = event hash, id = entity */
#define ME_LAYER 2                 /* x = CRC of the layer name, a = vtable slot (4 off, 5 enable, 6 disable) */
#define ME_OBJ 3                   /* s = objective tag, a = popup */
#define ME_STATE 4                 /* s = mission table, see mis_blob */
typedef struct { unsigned char kind, a, old, pad; unsigned x; unsigned long long id; char s[48]; } MisEff;   /* 64 bytes */
typedef struct { unsigned magic, epoch, first, count, total, sess; int wallet, applied; unsigned reqack, pad; MisEff e[16]; } MisPkt;
typedef struct { unsigned magic, epoch, next, sess; int cum; unsigned req; char mission[16]; } MakPkt;
#define MIS_LOG 2048
static MisEff g_me[MIS_LOG];
static DWORD g_me_t[MIS_LOG];
static unsigned g_me_n, g_mis_epoch;
static DWORD g_mis_epoch_t;
static int g_missync = 1, g_mis_apply, g_mis_inobj;
static unsigned g_mis_ack, g_mis_next, g_mis_rxep, g_mis_sess;      /* host: what the peer has; joiner: next wanted, epoch seen, our session */
static DWORD g_mis_ack_t, g_mis_sent_t;
static int g_mis_cum, g_mis_wlast = -1, g_mis_applied;
static unsigned g_mis_peersess, g_mis_reqseq, g_mis_reqdone, g_mis_reqack;
static char g_mis_req[16];
static unsigned char g_mis_state[48];
static int mis_guest(void)
{ return g_missync && g_npc_role == 2 && !g_mis_apply; }
static unsigned me_group(const MisEff *e)      /* effects of one group on one target replace each other */
{
    if (e->kind != ME_EVENT) return e->kind * 0x100u;
    switch (e->x) {
    case 0x7F9A0D10u: case 0x9AA93670u: case 0xEEC7CC3Eu: return 1;            /* marker on, off, available */
    case 0x9051ABE1u: case 0x87A9BB9Eu: return 2;                             /* door */
    case 0x7D93A379u: case 0x521B96F1u: return 3;                             /* pickup */
    case 0xBF732FB9u: case 0xE669F133u: return 4;                             /* proximity trigger */
    case 0x07E2DC2Du: case 0x9FCEB293u: return 5;                             /* trigger */
    case 0x514E1B4Eu: case 0xD0168718u: return 6;                             /* navmesh */
    case 0x22A358E3u: case 0x0B7ABDBDu: return 7;                             /* may be destroyed */
    case 0x94B67237u: case 0xBB567818u: return 8;                             /* social region (ceasefire) */
    case 0x58733E68u: case 0x25559F79u: return 9;                             /* vehicle may be destroyed */
    case 0x38E1C407u: case 0x11B6D6B2u: return 10;                            /* vehicle may be used */
    }
    return 0;                                                                  /* not sent: player, buddy, sound, scenes */
}
static int me_same(const MisEff *a, const MisEff *b)      /* the later one of these is enough */
{
    return me_group(a) == me_group(b) && a->id == b->id && (a->kind != ME_LAYER || a->x == b->x);
}
static void mis_note(MisEff *e);
static void mis_blob(unsigned char *b)
{
    BYTE *m = mis_mgr(), *e;
    int k, o = 6;
    unsigned i;
    memset(b, 0, 48);
    if (!m) return;
    b[0] = m[0x40]; b[1] = (BYTE)*(int *)(m + 0x174); b[2] = m[0x178];
    for (k = 0; k < 3; k++) for (i = 0; (e = mis_entry(m, k, i)) && o < 48; i++, b[3 + k]++)
        b[o++] = (e[0x40] ? 1 : 0) | (k && e[0x4C] ? 2 : 0) | (k && e[0x4D] ? 4 : 0) | (k == 1 && e[0x4E] ? 8 : 0);
}
static void mis_state_check(void)
{
    unsigned char b[48];
    MisEff e;
    mis_blob(b);
    if (!b[0] || !memcmp(b, g_mis_state, 48)) return;
    memcpy(g_mis_state, b, 48);
    memset(&e, 0, sizeof e); e.kind = ME_STATE; memcpy(e.s, b, 48);
    mis_note(&e);
}
static void mis_note(MisEff *e)
{
    unsigned i, j, n;
    if (e->kind != ME_STATE) mis_state_check();
    if (g_me_n == MIS_LOG) {      /* full: keep the last effect of each group and target, under a new epoch */
        for (i = n = 0; i < g_me_n; i++) {
            for (j = i + 1; j < g_me_n; j++) if (me_same(&g_me[j], &g_me[i])) break;
            if (j == g_me_n) { g_me[n] = g_me[i]; g_me_t[n++] = g_me_t[i]; }
        }
        g_me_n = n; g_mis_epoch++; g_mis_ack = 0;
        logf_("mis: effect list packed to %u", n);
        if (n == MIS_LOG) return;
    }
    g_me[g_me_n] = *e; g_me_t[g_me_n++] = GetTickCount();
}
static void mis_epoch_new(void)
{
    g_mis_epoch_t = GetTickCount(); g_mis_epoch = g_mis_epoch_t | 1; g_me_n = g_mis_ack = 0;
    memset(g_mis_state, 0, sizeof g_mis_state);
}
/* vtable slots 4 (off), 5 (enable), 6 (disable) of a mission layer, patched when the first one is asked for */
typedef void (__attribute__((thiscall)) *lay_t)(BYTE *);
static lay_t g_lay_o[3];
static void lay_call(BYTE *o, int k)
{
    static const char *nm[3] = { "off", "on", "disabled" };
    if (g_mislog) logf_("mis: layer %08x %s%s", *(unsigned *)(o + 4), nm[k], mis_guest() && o == g_lay_last ? " (our script, dropped)" : "");
    if (mis_guest() && o == g_lay_last) { g_lay_last = NULL; return; }
    if (g_npc_role == 1) { MisEff e; memset(&e, 0, sizeof e); e.kind = ME_LAYER; e.a = (BYTE)(4 + k); e.x = *(unsigned *)(o + 4); e.id = e.x; mis_note(&e); }
    g_lay_o[k](o);
}
static void __attribute__((thiscall)) lay_off(BYTE *o) { lay_call(o, 0); }
static void __attribute__((thiscall)) lay_on(BYTE *o) { lay_call(o, 1); }
static void __attribute__((thiscall)) lay_dis(BYTE *o) { lay_call(o, 2); }
static void lay_hook(BYTE *o)
{
    void **vt = *(void ***)o, *h[3] = { (void *)lay_off, (void *)lay_on, (void *)lay_dis };
    DWORD old;
    int i;
    if (g_lay_o[0] || IsBadReadPtr(vt, 40)) return;
    logf_("mis: layer vtable D+%lx, slots 4-6 D+%lx D+%lx D+%lx", (unsigned long)((DWORD)vt - (DWORD)g_base), (unsigned long)((DWORD)vt[4] - (DWORD)g_base),
          (unsigned long)((DWORD)vt[5] - (DWORD)g_base), (unsigned long)((DWORD)vt[6] - (DWORD)g_base));
    if (!VirtualProtect(vt, 40, PAGE_READWRITE, &old)) return;
    for (i = 0; i < 3; i++) { g_lay_o[i] = (lay_t)vt[4 + i]; vt[4 + i] = h[i]; }
    VirtualProtect(vt, 40, old, &old);
}
static int *mis_wallet(void)
{
    void *hd = NULL;
    BYTE *o = g_net_id ? entity_obj(g_net_id, &hd) : NULL, *c;
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!o || !*(int *)(g_base + 0x16491C8)) return NULL;
    c = ((BYTE *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(o, g_base + 0x16491D8);
    return c && !IsBadWritePtr(c + 0x10, 4) ? (int *)(c + 0x10) : NULL;
}
static void mis_apply(const MisEff *e)
{
    BYTE *m, *q;
    int k, o = 6;
    unsigned i;
    g_mis_apply = 1;
    if (e->kind == ME_EVENT) {
        BYTE *dm = g_dom_mgr;
        if (!dm) { char out[16]; lua_eval("CDominoManager_GetInstance():SendRegisteredEventToEntity('0', 'x') __out = 'ok'", out, sizeof out); dm = g_dom_mgr; }
        if (dm) mis_h_ev(dm, (unsigned)e->id, (unsigned)(e->id >> 32), e->x); else logf_("mis: no Domino manager, event %08x lost", e->x);
    } else if (e->kind == ME_LAYER) {
        char out[16];
        g_lay_mgr = NULL;
        lua_eval("CGameMissionMgr_GetInstance():GetMission('x') __out = 'ok'", out, sizeof out);
        q = g_lay_mgr ? *(BYTE **)(g_lay_mgr + 0x1C) : NULL;
        if (q) {
            BYTE *a = *(BYTE **)q;
            unsigned n = *(unsigned *)(q + 4);
            for (i = 0; i < n && n < 5000 && *(unsigned *)(a + 4) != e->x; i++) a += 0x28;
            if (i < n && n < 5000) { lay_hook(a); ((lay_t)(*(void ***)a)[e->a])(a); }
            else logf_("mis: no layer %08x here", e->x);
        } else logf_("mis: no layer manager");
    } else if (e->kind == ME_OBJ) {
        GStr s;
        memset(&s, 0, sizeof s);
        s.al = g_base + 0xFD42D1; s.cap = 15; s.len = (unsigned)strlen(e->s); if (s.len > 15) s.len = 15;
        memcpy(s.u.b, e->s, s.len);
        mis_h_obj(s, e->a && !e->old);
    } else if (e->kind == ME_STATE && (m = mis_mgr())) {
        const BYTE *b = (const BYTE *)e->s;
        m[0x40] = b[0];
        for (k = 0; k < 3; k++) for (i = 0; i < b[3 + k] && o < 48; i++, o++) if ((q = mis_entry(m, k, i))) {
            q[0x40] = b[o] & 1;
            if (k) { q[0x4C] = b[o] >> 1 & 1; q[0x4D] = b[o] >> 2 & 1; }
            if (k == 1) q[0x4E] = b[o] >> 3 & 1;
        }
        if (*(int *)(m + 0x174) != b[1] || m[0x178] != b[2]) mis_h_set(m, b[1], b[2]);
        { char cu[96]; mis_cur(cu, sizeof cu); logf_("mis: state from the host: %s", cu); }
    }
    g_mis_apply = 0;
}
static void mis_send(DWORD now)
{
    MisPkt k;
    unsigned i, j;
    int *w = mis_wallet();
    memset(&k, 0, sizeof k);
    k.magic = MIS_MAGIC; k.epoch = g_mis_epoch; k.first = g_mis_ack; k.total = g_me_n; k.sess = g_mis_peersess;
    k.wallet = w && now - g_mis_epoch_t > 5000 ? *w : -1;      /* during a load it reads 0 */
    k.applied = g_mis_applied; k.reqack = g_mis_reqdone;
    for (i = g_mis_ack; i < g_me_n && k.count < 16; i++) {
        MisEff *e = &k.e[k.count++];
        *e = g_me[i];
        if (now - g_me_t[i] < 10000) continue;
        e->old = 1;                  /* no popup for old news, and nothing that a later effect replaced */
        for (j = i + 1; j < g_me_n; j++) if (me_same(&g_me[j], e)) { e->kind = ME_NONE; break; }
    }
    sendto(g_ns, (char *)&k, (int)(offsetof(MisPkt, e) + k.count * sizeof(MisEff)), 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    g_mis_sent_t = now;
}
static void mis_ack_send(DWORD now)
{
    MakPkt k;
    memset(&k, 0, sizeof k);
    k.magic = MAK_MAGIC; k.epoch = g_mis_rxep; k.next = g_mis_next; k.sess = g_mis_sess; k.cum = g_mis_cum; k.req = g_mis_reqseq;
    memcpy(k.mission, g_mis_req, sizeof k.mission);
    sendto(g_ns, (char *)&k, sizeof k, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
    g_mis_sent_t = now;
}
static void mis_rx(const MisPkt *k, int r)      /* joiner */
{
    unsigned i;
    int *w;
    if (!g_missync || g_npc_role != 2 || !player_ready(g_net_id) || k->count > 16 || r < (int)(offsetof(MisPkt, e) + k->count * sizeof(MisEff))) return;
    if (k->epoch != g_mis_rxep) { logf_("mis: the host's mission list %08x, %u effects", k->epoch, k->total); g_mis_rxep = k->epoch; g_mis_next = 0; }
    for (i = 0; i < k->count; i++) if (k->first + i == g_mis_next) { if (k->e[i].kind) mis_apply(&k->e[i]); g_mis_next++; }
    if (g_mis_reqseq && k->reqack == g_mis_reqseq) g_mis_reqack = k->reqack;
    if (k->sess == g_mis_sess && k->wallet >= 0 && (w = mis_wallet())) {
        int t;
        if (g_mis_wlast >= 0) g_mis_cum += *w - g_mis_wlast;
        t = k->wallet + (g_mis_cum - k->applied); if (t < 0) t = 0;
        if (*w != t) logf_("mis: diamonds %d -> %d (shared wallet)", *w, t);
        *w = g_mis_wlast = t;
    }
    if (k->count) mis_ack_send(GetTickCount());
}
/* host: the guest took the folder of a mission on offer. The same calls the briefing script makes (MissionAcceptedBroadcast) */
static void mis_take(const char *id)
{
    BYTE *m = mis_mgr(), *e;
    char code[500], out[32];
    unsigned i;
    for (i = 0; m && (e = mis_entry(m, 1, i)) && strcmp(gs_c((GStr *)(e + 8)), id); i++) ;
    if (!m || !e || *(int *)(m + 0x174) != 1 || e[0x40] || e[0x4D] || e[4] != m[0x40]) { logf_("mis: the other player asks for %s: refused, not on offer", id); return; }
    logf_("mis: the other player takes %s", id);
    snprintf(code, sizeof code, "Globals.MASTER_GameGlobals.AcceptedMissionID = '%s' GetFCXMissionManager():SetLibraryMissionState('Accepted', '%s') "
             "CScriptCallbackSystem_GetInstance():BroadcastMessage('LibraryMission_Accepted') GetFCXMissionManager():GiveMissionReward('%s') __out = 'ok'", id, id, id);
    lua_eval(code, out, sizeof out);
}
static void mak_rx(const MakPkt *k)             /* host */
{
    int *w;
    char id[17];
    if (!g_missync || g_npc_role != 1) return;
    if (k->sess != g_mis_peersess) { logf_("mis: a new session of the guest"); g_mis_peersess = k->sess; g_mis_applied = 0; g_mis_reqdone = 0; }
    g_mis_ack = k->epoch == g_mis_epoch && k->next <= g_me_n ? k->next : 0;
    g_mis_ack_t = GetTickCount();
    if (k->cum != g_mis_applied && (w = mis_wallet())) {
        logf_("mis: the guest's diamonds %+d, wallet %d", k->cum - g_mis_applied, *w);
        *w += k->cum - g_mis_applied; if (*w < 0) *w = 0;
        g_mis_applied = k->cum;
    }
    if (k->req > g_mis_reqdone) {
        g_mis_reqdone = k->req;
        memcpy(id, k->mission, 16); id[16] = 0;
        if (strspn(id, "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") == strlen(id) && id[0]) mis_take(id);
    }
}
static void mis_tick(DWORD now)
{
    if (!g_missync || !g_ns || !player_ready(g_net_id)) return;
    if (g_npc_role == 1) {
        mis_state_check();
        if (now - g_mis_ack_t < 5000 && now - g_mis_sent_t >= (g_mis_ack < g_me_n ? 150u : 500u)) mis_send(now);
    } else if (g_npc_role == 2) {
        if (!g_mis_sess) g_mis_sess = now | 1;
        if (now - g_mis_sent_t >= (g_mis_reqseq != g_mis_reqack ? 200u : 500u)) mis_ack_send(now);
    }
}

/* an effect of a script on the host */
static void mis_capture(int kind, int a, unsigned x, unsigned long long id, const char *s)
{
    MisEff e;
    if (g_npc_role != 1) return;
    memset(&e, 0, sizeof e);
    e.kind = (BYTE)kind; e.a = (BYTE)a; e.x = x; e.id = id;
    if (s) strncpy(e.s, s, sizeof e.s - 1);
    if (!me_group(&e)) return;
    mis_note(&e);
}
/* joiner: our briefing script says the player took the folder */
static void mis_guest_take(void)
{
    char out[32];
    lua_eval("__out = tostring(Globals.MASTER_GameGlobals.AcceptedMissionID)", out, sizeof out);
    memset(g_mis_req, 0, sizeof g_mis_req); strncpy(g_mis_req, out, sizeof g_mis_req - 1);
    g_mis_reqseq++;
    logf_("mis: we took %s, asking the host (request %u)", g_mis_req, g_mis_reqseq);
}

/* ---- doors (DOR1). The door graph's "Use Door" event (CGOStateEventFCXPawn req 6, Begin of Opening Door) runs
 * FUN_10727650(pawn comp) (stdcall): door id from the pawn's blackboard 0x3C06F343, its CDoor component (key
 * 11649A18), then FUN_106c4040(door comp, pawn handle): anim var 0x5B = door action (CDoor +0x4C), the door's
 * animation comp (FDF2F0) is bound to the pawn's animation (FUN_10524be0), weapon-safe zone in/out. So a door only
 * moves with its user's Pawn_Generic_Open_Door animation; calling it for an avatar that plays nothing did nothing.
 * Now: right before an open_door* signal goes out in SIG1 our player's door target goes out in DOR1, the peer puts it
 * in the avatar's blackboard, and the avatar's own door graph (from the signal) uses the door. ---- */
#define DOR_MAGIC 0x31524F44u      /* "DOR1" */
#define DOOR_BB_KEY 0x3C06F343u
typedef struct { unsigned magic, seq; unsigned long long door; int action, pad; } DoorPkt;   /* action = CDoor +0x4C */
#define DOOR_ACTION 0x4C            /* LastDoorAction (0 / 1 by the side the user stands on; descriptor 6C39A0) */
static int g_door_action;
static BYTE *door_comp(unsigned long long id)
{
    void *hd = NULL;
    BYTE *obj = id && id != ~0ULL ? entity_obj(id, &hd) : NULL, *dc;
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    dc = obj ? ((BYTE *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0x1649A18)) : NULL;
    return dc && !IsBadWritePtr(dc, DOOR_ACTION + 4) ? dc : NULL;
}
static void *g_door_orig;
static BYTE *volatile g_door_av;      /* the avatar's pawn comp (set by door_tick) */
static volatile unsigned g_door_used; /* bumped by the detour when the avatar uses a door */
static unsigned g_door_seq, g_door_rx_seq;
static unsigned long long g_door_last;
static DWORD g_door_t, g_door_sent_t;
static int g_doorsync = 1;
static void __attribute__((stdcall)) door_hook(BYTE *pawn)
{
    ((void (__attribute__((stdcall)) *)(BYTE *))g_door_orig)(pawn);
    if (pawn && pawn == g_door_av) g_door_used++;
}
static void door_install(void)
{
    /* 727650: sub esp,8; test byte [1164CDEC],1 (10 bytes, position independent), then push ebx */
    static const BYTE pro[10] = { 0x83, 0xEC, 0x08, 0xF6, 0x05, 0xEC, 0xCD, 0x64, 0x11, 0x01 };
    if (g_door_orig) return;
    if (memcmp(g_base + 0x727650, pro, sizeof pro)) { logf_("door: unexpected bytes at 727650, no door hook"); g_door_orig = (void *)1; return; }
    g_door_orig = make_detour(g_base + 0x727650, 10, (void *)door_hook, 1);
    logf_("door: use-door hook on 727650 installed");
}
static void door_send(void)
{
    DoorPkt k = { DOR_MAGIC, g_door_seq, g_door_last, g_door_action, 0 };
    sendto(g_ns, (char *)&k, sizeof k, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
}
/* called by sig_tick before it sends an open_door* signal */
static void door_target_send(void)
{
    if (!g_doorsync) return;
    BYTE *dc;
    /* the door code (6C43BE) sets our target (blackboard) and the door's action right after this signal */
    g_door_last = pawn_bb_u64(g_net_id, DOOR_BB_KEY);
    g_door_action = (dc = door_comp(g_door_last)) ? *(int *)(dc + DOOR_ACTION) : -1;
    g_door_seq++; g_door_t = g_door_sent_t = GetTickCount();
    logf_("door: our player opens door %llu, action %d -> peer", g_door_last, g_door_action);
    door_send();
}
static void door_rx(const DoorPkt *k)
{
    BYTE *dc;
    if (k->seq < g_door_rx_seq) g_door_rx_seq = 0;      /* the peer's probe restarted */
    if (k->seq == g_door_rx_seq) return;
    g_door_rx_seq = k->seq;
    if (!g_doorsync || !g_av_id) return;
    /* the door's action picks the side of the animation: left as it was here, the avatar jumped to the other side */
    if ((dc = door_comp(k->door)) && (k->action == 0 || k->action == 1)) *(int *)(dc + DOOR_ACTION) = k->action;
    logf_("door: the peer opens door %llu, action %d (door comp %p) -> avatar's target: %d", k->door, k->action, dc,
          pawn_bb_set_u64(g_av_id, DOOR_BB_KEY, k->door));
}
static void door_tick(DWORD now)
{
    static unsigned seen;
    if (!g_door_orig) door_install();
    g_door_av = g_av_id ? pawn_comp_of(g_av_id) : NULL;
    if (g_door_used != seen) { seen = g_door_used; logf_("door: the avatar used door %llu", pawn_bb_u64(g_av_id, DOOR_BB_KEY)); }
    /* repeat twice, 100 ms apart, like SIG1 (DOR1 goes out before the signal, so it arrives first) */
    if (g_doorsync && g_door_seq && now - g_door_t < 250 && now - g_door_sent_t >= 100) { door_send(); g_door_sent_t = now; }
}

/* acstream 0|1: animcheck probe stream (coop-anything tools/animcheck, FORMAT.md) into bin\coop_anim.jsonl, 20 Hz:
 * our player, the other player's avatar and the synced NPCs (host: the ones it sends; joiner: the puppets, under the
 * host's id so both files use the same ref). rx_ms = GetTickCount, shared by both copies on one PC. No bones and no
 * animation groups yet (FC2 move state ids have no category table), so pose / tpose / sliding stay off. Read only. */
static int ac_actor(char *b, int o, int cap, unsigned long long ent, unsigned long long ref, int player, const char *weap)
{
    void *hd = NULL;
    BYTE *obj = ent ? entity_obj(ent, &hd) : NULL;
    float mx = 0, hp, yaw;
    unsigned wf = 0;
    const char *s;
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (!obj || IsBadReadPtr(obj, 0x70) || o > cap - 400) return o;
    hp = npc_hp(obj, &mx);
    yaw = atan2f(*(float *)(obj + 0x34), *(float *)(obj + 0x30));
    if (weap) for (s = weap; *s; s++) wf = wf * 31u + (unsigned char)*s;
    o += snprintf(b + o, cap - o, "%s{\"ref\":\"0x%llX\",\"pos\":[%.3f,%.3f,%.3f],\"rot\":[0,0,%.4f],\"cell\":0,\"dead\":%s%s",
                  b[o - 1] == '[' ? "" : ",", ref, *(float *)(obj + 0x60), *(float *)(obj + 0x64), *(float *)(obj + 0x68), yaw,
                  hp <= 0 && mx > 0 ? "true" : "false", player == 1 ? ",\"player\":true" : player == 2 ? ",\"avatar\":true" : "");
    if (weap) o += snprintf(b + o, cap - o, ",\"weapon\":{\"out\":%s,\"form\":\"0x%X\"}", *weap ? "true" : "false", wf);
    o += snprintf(b + o, cap - o, "}");
    return o;
}
static void ac_tick(DWORD now)
{
    static DWORD last;
    static unsigned frame;
    char b[16384];
    int o, i;
    if (!g_acstream || now - last < 50 || !player_ready(g_net_id)) return;
    last = now;
    if (!g_acf) {
        char path[MAX_PATH];
        GetModuleFileNameA(g_self, path, MAX_PATH);
        strcpy(strrchr(path, '\\') + 1, "coop_anim.jsonl");
        if (!(g_acf = fopen(path, "a"))) { g_acstream = 0; logf_("acstream: cannot open %s", path); return; }
        logf_("acstream: writing %s (our player %llx, avatar %llx)", path, g_net_id, g_av_id);
    }
    o = snprintf(b, sizeof b, "{\"machine\":\"%s\",\"t_ms\":%lu,\"rx_ms\":%lu,\"frame\":%u,\"actors\":[", g_npc_role == 2 ? "client" : "host",
                 (unsigned long)now, (unsigned long)now, ++frame);
    o = ac_actor(b, o, sizeof b, g_net_id, g_npc_role == 2 ? 0xB1ull : 0xA1ull, 1, g_tx_weap);   /* both players share an entity id (one save) */
    if (g_av_id) o = ac_actor(b, o, sizeof b, g_av_id, g_av_id, 2, g_av_weap);
    if (g_npc_role == 1) for (i = 0; i < g_nh_n; i++) o = ac_actor(b, o, sizeof b, g_nh[i].id, g_nh[i].id, 0, g_nh[i].wname);
    /* joiner: the puppet's own entity (a copy spawned here has another id), reported under the host's id */
    if (g_npc_role == 2) for (i = 0; i < g_np_n; i++) if (g_np[i].state == 1)
        o = ac_actor(b, o, sizeof b, g_np[i].lid ? g_np[i].lid : g_np[i].id, g_np[i].id, 0, g_np[i].wname);
    if (o < (int)sizeof b - 4) { memcpy(b + o, "]}\n", 4); fputs(b, g_acf); if (frame % 20 == 0) fflush(g_acf); }
}
/* bridge <port>: a read-only server for coop-anything tools/inspect (tools/bridge/PROTOCOL.md, version 1): JSON lines
 * over TCP on 127.0.0.1, methods ping, version, methods and state; everything else answers -32601 (nothing here can
 * change the game). The main thread builds the state snapshot every 250 ms (br_tick); the socket threads only copy it.
 * Writes bin\coop_bridge.json with the endpoint. */
static CRITICAL_SECTION g_br_cs;
static char g_br_state[8192] = "{}";
static volatile LONG g_br_frames;
static volatile DWORD g_br_lastframe;
static int g_br_port;
static double g_pf_fps_last;
static DWORD g_pf_worst_last;
static void br_send(SOCKET s, const char *t) { int n = (int)strlen(t), k; while (n > 0 && (k = send(s, t, n, 0)) > 0) { t += k; n -= k; } }
static DWORD WINAPI br_conn(LPVOID arg)
{
    SOCKET s = (SOCKET)(ULONG_PTR)arg;
    char in[8192], out[10240], id[64], meth[48];
    int have = 0, k;
    for (;;) {
        char *nl;
        if ((k = recv(s, in + have, (int)sizeof in - 1 - have, 0)) <= 0) break;
        have += k; in[have] = 0;
        while ((nl = strchr(in, '\n'))) {
            char *q, *e;
            *nl = 0;
            strcpy(id, "null"); meth[0] = 0;
            if ((q = strstr(in, "\"id\"")) && (q = strchr(q, ':'))) {
                q++; while (*q == ' ') q++;
                e = q; if (*e == '"') { e++; while (*e && *e != '"') e++; if (*e) e++; } else while (*e && *e != ',' && *e != '}' && *e != ' ') e++;
                if (e > q && e - q < (int)sizeof id) { memcpy(id, q, e - q); id[e - q] = 0; }
            }
            if ((q = strstr(in, "\"method\"")) && (q = strchr(q + 8, '"'))) {
                q++; e = strchr(q, '"');
                if (e && e - q < (int)sizeof meth) { memcpy(meth, q, e - q); meth[e - q] = 0; }
            }
            if (in[0] == 0 || in[0] == '\r') { }
            else if (!strcmp(meth, "ping")) {
                DWORD age = g_br_lastframe ? GetTickCount() - g_br_lastframe : (DWORD)-1;
                snprintf(out, sizeof out, "{\"id\":%s,\"result\":{\"pong\":true,\"protocol\":1,\"game\":\"farcry2\",\"pid\":%lu,\"frames\":%ld,\"mainLoopAgeMs\":%ld,\"ready\":%s,\"loadedCount\":%d}}\n",
                         id, GetCurrentProcessId(), g_br_frames, g_br_lastframe ? (long)age : -1L, player_ready(g_net_id) ? "true" : "false", player_ready(g_net_id) ? 1 : 0);
                br_send(s, out);
            } else if (!strcmp(meth, "version")) {
                snprintf(out, sizeof out, "{\"id\":%s,\"result\":{\"protocol\":1,\"game\":\"farcry2\",\"build\":\"%s\",\"server\":\"fc2-probe-c 1\",\"pid\":%lu}}\n", id, __DATE__, GetCurrentProcessId());
                br_send(s, out);
            } else if (!strcmp(meth, "methods")) {
                snprintf(out, sizeof out, "{\"id\":%s,\"result\":{\"methods\":[\"ping\",\"version\",\"methods\",\"state\"]}}\n", id);
                br_send(s, out);
            } else if (!strcmp(meth, "state")) {
                EnterCriticalSection(&g_br_cs);
                snprintf(out, sizeof out, "{\"id\":%s,\"result\":%s}\n", id, g_br_state);
                LeaveCriticalSection(&g_br_cs);
                br_send(s, out);
            } else {
                snprintf(out, sizeof out, "{\"id\":%s,\"error\":{\"code\":-32601,\"message\":\"method not found (this bridge only reads)\"}}\n", id);
                br_send(s, out);
            }
            have -= (int)(nl + 1 - in); memmove(in, nl + 1, have + 1);
        }
        if (have >= (int)sizeof in - 1) break;
    }
    closesocket(s);
    return 0;
}
static DWORD WINAPI br_listen(LPVOID arg)
{
    SOCKET ls = (SOCKET)(ULONG_PTR)arg, s;
    while ((s = accept(ls, NULL, NULL)) != INVALID_SOCKET) {
        HANDLE h = CreateThread(NULL, 0, br_conn, (LPVOID)(ULONG_PTR)s, 0, NULL);
        if (h) CloseHandle(h); else closesocket(s);
    }
    return 0;
}
static void br_start(int port)
{
    WSADATA wd;
    SOCKET ls;
    struct sockaddr_in a;
    char path[MAX_PATH];
    FILE *f;
    if (g_br_port) { logf_("bridge: already on port %d", g_br_port); return; }
    WSAStartup(MAKEWORD(2, 2), &wd);
    InitializeCriticalSection(&g_br_cs);
    ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons((u_short)port); a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (ls == INVALID_SOCKET || bind(ls, (struct sockaddr *)&a, sizeof a) || listen(ls, 4)) { logf_("bridge: cannot listen on 127.0.0.1:%d (%d)", port, WSAGetLastError()); if (ls != INVALID_SOCKET) closesocket(ls); return; }
    g_br_port = port;
    CloseHandle(CreateThread(NULL, 0, br_listen, (LPVOID)(ULONG_PTR)ls, 0, NULL));
    GetModuleFileNameA(g_self, path, MAX_PATH);
    strcpy(strrchr(path, '\\') + 1, "coop_bridge.json");
    if ((f = fopen(path, "w"))) { fprintf(f, "{\"protocol\": 1, \"game\": \"farcry2\", \"pid\": %lu, \"endpoints\": [\"tcp://127.0.0.1:%d\"]}\n", GetCurrentProcessId(), port); fclose(f); }
    logf_("bridge: read-only inspect server on tcp://127.0.0.1:%d", port);
}
static int br_ent(char *b, int o, int cap, const char *name, unsigned long long id, const char *weap)
{
    void *hd = NULL;
    BYTE *obj = id ? entity_obj(id, &hd) : NULL;
    float mx = 0, hp = 0;
    if (hd) (*(int *)((BYTE *)hd + 8))--;
    if (obj && !IsBadReadPtr(obj, 0x70)) hp = npc_hp(obj, &mx);
    if (!obj || IsBadReadPtr(obj, 0x70)) return o + snprintf(b + o, cap - o, "\"%s\":null,", name);
    return o + snprintf(b + o, cap - o, "\"%s\":{\"id\":\"0x%llX\",\"pos\":[%.1f,%.1f,%.1f],\"hp\":%.0f,\"weapon\":\"%s\"},", name, id,
                        *(float *)(obj + 0x60), *(float *)(obj + 0x64), *(float *)(obj + 0x68), hp, weap ? weap : "");
}
static void br_tick(DWORD now)
{
    static DWORD last;
    char b[8192];
    int o = 0, i, pup = 0;
    BYTE *g, *s;
    int alarm = -1;
    InterlockedIncrement(&g_br_frames); g_br_lastframe = now;
    if (!g_br_port || now - last < 250) return;
    last = now;
    g = *(BYTE **)(g_base + 0x1607408);
    s = g && !IsBadReadPtr(g + 0xC, 4) ? *(BYTE **)(g + 0xC) : NULL;
    if (s && !IsBadReadPtr(s + 0x198, 1)) alarm = s[0x198];
    for (i = 0; i < g_np_n; i++) if (g_np[i].state == 1) pup++;
    o += snprintf(b + o, sizeof b - o, "{\"role\":\"%s\",", g_npc_role == 1 ? "host" : g_npc_role == 2 ? "client" : "none");
    o = br_ent(b, o, sizeof b, "player", g_net_id, g_tx_weap);
    o = br_ent(b, o, sizeof b, "avatar", g_av_id, g_av_weap);
    o += snprintf(b + o, sizeof b - o, "\"peer\":{\"pos\":[%.1f,%.1f,%.1f],\"weapon\":\"%s\",\"seq\":%u},", g_remote.pos[0], g_remote.pos[1], g_remote.pos[2], g_rx_weap, g_remote.seq);
    o += snprintf(b + o, sizeof b - o, "\"net\":{\"tx\":%u,\"rx\":%u,\"drop\":%u,\"age_ms\":%ld},", g_net_tx, g_net_rx, g_net_drop, g_net_lastrx ? (long)(now - g_net_lastrx) : -1L);
    o += snprintf(b + o, sizeof b - o, "\"npc\":{\"host_sends\":%d,\"host_count\":%d,\"puppets\":%d,\"max\":%d},", g_nh_n, (int)g_np_hostcount, pup, NPC_MAX);
    o += snprintf(b + o, sizeof b - o, "\"town\":{\"alarm\":%d},\"perf\":{\"fps\":%.0f,\"worst_ms\":%lu}}", alarm, g_pf_fps_last, (unsigned long)g_pf_worst_last);
    EnterCriticalSection(&g_br_cs);
    memcpy(g_br_state, b, (size_t)o + 1);
    LeaveCriticalSection(&g_br_cs);
}
/* threat (experiment): post the social-region combat event that ForceSocialRegionToCombat posts for the player
 * (FUN_10961840 mode 0: event ctor FUN_10a0b320, 0x58 bytes; +0x10/+0x1c the threat's position, +0x28 = 1,
 * +0x50 = 10, +0x2C = the agent's +0xC; queue = agent +0x6C, FUN_10327130), but with the avatar's position and its
 * entity id at +0x30/+0x34, which the region hands to each NPC as the entity to react to (FUN_10970e20 ->
 * FUN_1096b100). Sent to every NPC agent within `rad` m of the avatar. Returns how many got it. */
static int threat_post(float rad)
{
    typedef void *(__cdecl *alloc_t)(unsigned size, unsigned flags);
    typedef void *(__attribute__((thiscall)) *ctor_t)(void *ev);
    typedef void (__attribute__((thiscall)) *post_t)(void *queue, void *ev);
    typedef void *(__attribute__((thiscall)) *gc_t)(void *ent, void *key);
    void *ha = NULL;
    BYTE *av = g_av_id ? entity_obj(g_av_id, &ha) : NULL;
    int i, n = 0;
    if (ha) (*(int *)((BYTE *)ha + 8))--;
    if (!av || g_npc_role != 1) return -1;
    for (i = 0; i < g_nh_n; i++) {
        void *hd = NULL;
        BYTE *o = entity_obj(g_nh[i].id, &hd), *cp, *ag, *ev;
        float mx = 0, dx, dy;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (!o || npc_hp(o, &mx) <= 0) continue;
        dx = *(float *)(o + 0x60) - *(float *)(av + 0x60); dy = *(float *)(o + 0x64) - *(float *)(av + 0x64);
        if (dx * dx + dy * dy > rad * rad) continue;
        cp = ((gc_t)(g_base + 0x4E2CC0))(o, (void *)(g_base + 0xFE4090));
        ag = cp ? *(BYTE **)(cp + 0x14) : NULL;
        if (!ag || IsBadReadPtr(ag + 0x6C, 4) || !*(void **)(ag + 0x6C)) continue;
        ev = ((alloc_t)(g_base + 0x228F30))(0x58, 0);
        if (!ev) continue;
        ((ctor_t)(g_base + 0xA0B320))(ev);
        memcpy(ev + 0x10, av + 0x60, 12);
        memcpy(ev + 0x1C, av + 0x60, 12);
        ev[0x28] = 1;
        *(int *)(ev + 0x50) = 10;
        *(int *)(ev + 0x2C) = *(int *)(ag + 0xC);
        *(unsigned long long *)(ev + 0x30) = g_av_id;
        (*(int *)(ev + 4)) += 2;      /* ours + the argument's, which the queue releases */
        ((post_t)(g_base + 0x327130))(*(void **)(ag + 0x6C), ev);
        if (--(*(int *)(ev + 4)) == 0) ((void (__attribute__((thiscall)) *)(void *))(*(void ***)ev)[1])(ev);
        n++;
    }
    return n;
}
/* tgtscan (research): for every host NPC agent in a combat state (+0x274 2..5), list the offsets (0..0x1000 of the
 * agent, and one level down through pointers in the first 0x300 bytes, 0x200 each) that hold our player's entity id
 * (low dword), its entity object, its pawn component or the global player agent [D+1652108]; the same for the avatar.
 * Looking for where an NPC keeps its current target. */
static void tgt_scan(void)
{
    typedef void *(__attribute__((thiscall)) *gc_t)(void *ent, void *key);
    void *h1 = NULL, *h2 = NULL;
    BYTE *po = entity_obj(g_net_id, &h1), *ao = g_av_id ? entity_obj(g_av_id, &h2) : NULL;
    DWORD want[8], *hits;
    const char *nm[8] = { "player id", "player obj", "player pawn", "player agent", "avatar id", "avatar obj", "avatar pawn", "avatar agent" };
    int i, k, nw = 8;
    if (h1) (*(int *)((BYTE *)h1 + 8))--;
    if (h2) (*(int *)((BYTE *)h2 + 8))--;
    want[0] = (DWORD)g_net_id; want[1] = (DWORD)po; want[2] = po ? (DWORD)((gc_t)(g_base + 0x4E2CC0))(po, (void *)(g_base + 0xFDE39C)) : 1;
    want[3] = *(DWORD *)(g_base + 0x1652108);
    want[4] = (DWORD)g_av_id; want[5] = (DWORD)ao; want[6] = ao ? (DWORD)((gc_t)(g_base + 0x4E2CC0))(ao, (void *)(g_base + 0xFDE39C)) : 1;
    { BYTE *c2 = ao ? ((gc_t)(g_base + 0x4E2CC0))(ao, (void *)(g_base + 0xFE4090)) : NULL; want[7] = c2 ? *(DWORD *)(c2 + 0x14) : 1; }
    (void)hits;
    for (i = 0; i < g_nh_n; i++) {
        void *hd = NULL;
        BYTE *o = entity_obj(g_nh[i].id, &hd), *cp, *ag;
        char line[1400];
        int len = 0, st;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (!o) continue;
        cp = ((gc_t)(g_base + 0x4E2CC0))(o, (void *)(g_base + 0xFE4090));
        ag = cp ? *(BYTE **)(cp + 0x14) : NULL;
        if (!ag || IsBadReadPtr(ag, 0x1000)) continue;
        st = *(int *)(ag + 0x274);
        if (st < 2 || st > 5) continue;
        len = snprintf(line, sizeof line, "tgtscan %llu state %d:", g_nh[i].id, st);
        for (k = 0; k + 4 <= 0x1000 && len < (int)sizeof line - 60; k += 4) {
            DWORD v = *(DWORD *)(ag + k);
            int w;
            for (w = 0; w < nw; w++) if (v == want[w] && v > 1 && (w % 4 != 0 || (k + 8 <= 0x1000 && *(DWORD *)(ag + k + 4) == (DWORD)((w ? g_av_id : g_net_id) >> 32)))) len += snprintf(line + len, sizeof line - len, " +%X=%s", k, nm[w]);
            if (k < 0x300 && v > 0x10000 && !IsBadReadPtr((void *)v, 0x200)) {
                int q;
                for (q = 0; q + 4 <= 0x200 && len < (int)sizeof line - 60; q += 4) {
                    DWORD v2 = *(DWORD *)((BYTE *)v + q);
                    for (w = 0; w < nw; w++) if (v2 == want[w] && v2 > 1 && (w % 4 != 0 || (q + 8 <= 0x200 && *(DWORD *)((BYTE *)v + q + 4) == (DWORD)((w ? g_av_id : g_net_id) >> 32)))) len += snprintf(line + len, sizeof line - len, " +%X->+%X=%s", k, q, nm[w]);
                }
            }
        }
        {
            int offs[4] = { 0x68, 0x214, 0x220, 0xD0 }, z;
            for (z = 0; z < 4 && len < (int)sizeof line - 40; z++) {
                BYTE *sub = *(BYTE **)(ag + offs[z]);
                if (sub && !IsBadReadPtr(sub, 8)) len += snprintf(line + len, sizeof line - len, " [+%X vt %X]", offs[z], *(DWORD *)sub - (DWORD)g_base);
            }
        }
        logf_("%s", line);
    }
}
/* tgtswap (experiment): in host NPC agents fighting (+0x274 2..5) that are nearer the avatar than our player, the
 * nodes at agent+0x214 / +0x220 / +0x68->+0x70 that hold our player's agent at +0x30 (found by tgtscan: what looks
 * like the NPC's threat entry) get the avatar's agent instead. Returns how many entries were changed. */
static int tgt_swap(void)
{
    typedef void *(__attribute__((thiscall)) *gc_t)(void *ent, void *key);
    void *h1 = NULL, *h2 = NULL;
    BYTE *po = entity_obj(g_net_id, &h1), *ao = g_av_id ? entity_obj(g_av_id, &h2) : NULL, *c2, *aag;
    DWORD pag = *(DWORD *)(g_base + 0x1652108);
    int i, n = 0;
    if (h1) (*(int *)((BYTE *)h1 + 8))--;
    if (h2) (*(int *)((BYTE *)h2 + 8))--;
    if (!po || !ao || !pag) return -1;
    c2 = ((gc_t)(g_base + 0x4E2CC0))(ao, (void *)(g_base + 0xFE4090));
    aag = c2 ? *(BYTE **)(c2 + 0x14) : NULL;
    if (!aag) return -1;
    for (i = 0; i < g_nh_n; i++) {
        void *hd = NULL;
        BYTE *o = entity_obj(g_nh[i].id, &hd), *cp, *ag;
        float da, db;
        int st, z;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (!o) continue;
        cp = ((gc_t)(g_base + 0x4E2CC0))(o, (void *)(g_base + 0xFE4090));
        ag = cp ? *(BYTE **)(cp + 0x14) : NULL;
        if (!ag || IsBadReadPtr(ag, 0x300)) continue;
        st = *(int *)(ag + 0x274);
        if (st < 2 || st > 5) continue;
        da = (*(float *)(o + 0x60) - *(float *)(po + 0x60)) * (*(float *)(o + 0x60) - *(float *)(po + 0x60)) + (*(float *)(o + 0x64) - *(float *)(po + 0x64)) * (*(float *)(o + 0x64) - *(float *)(po + 0x64));
        db = (*(float *)(o + 0x60) - *(float *)(ao + 0x60)) * (*(float *)(o + 0x60) - *(float *)(ao + 0x60)) + (*(float *)(o + 0x64) - *(float *)(ao + 0x64)) * (*(float *)(o + 0x64) - *(float *)(ao + 0x64));
        if (db >= da) continue;
        for (z = 0; z < 3; z++) {
            BYTE *node = z == 0 ? *(BYTE **)(ag + 0x214) : z == 1 ? *(BYTE **)(ag + 0x220) : *(BYTE **)(ag + 0x68);
            int fo = z == 2 ? 0x70 : 0x30;
            if (node && !IsBadReadPtr(node + fo, 4) && *(DWORD *)(node + fo) == pag) { *(BYTE **)(node + fo) = aag; n++; }
        }
    }
    return n;
}
/* tgtwbp <n> (RE): in the first host NPC agent fighting our player (+0x274 2..5, node at agent+0x220 holds the global
 * player agent at +0x30), point that node at the avatar's agent and put the hardware write breakpoint on node+0x30:
 * the next n writes (the NPC putting its target back) are logged with the writer and the stack. */
static void tgt_wbp(int nmax)
{
    typedef void *(__attribute__((thiscall)) *gc_t)(void *ent, void *key);
    void *h2 = NULL;
    BYTE *ao = g_av_id ? entity_obj(g_av_id, &h2) : NULL, *c2, *aag;
    DWORD pag = *(DWORD *)(g_base + 0x1652108);
    int i;
    if (h2) (*(int *)((BYTE *)h2 + 8))--;
    c2 = ao ? ((gc_t)(g_base + 0x4E2CC0))(ao, (void *)(g_base + 0xFE4090)) : NULL;
    aag = c2 ? *(BYTE **)(c2 + 0x14) : NULL;
    for (i = 0; i < g_nh_n; i++) {
        void *hd = NULL;
        BYTE *o = entity_obj(g_nh[i].id, &hd), *cp, *ag, *node;
        int st;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (!o) continue;
        cp = ((gc_t)(g_base + 0x4E2CC0))(o, (void *)(g_base + 0xFE4090));
        ag = cp ? *(BYTE **)(cp + 0x14) : NULL;
        if (!ag || IsBadReadPtr(ag, 0x300)) continue;
        st = *(int *)(ag + 0x274);
        if (st < 2 || st > 5) continue;
        node = *(BYTE **)(ag + 0x220);
        if (!node || IsBadReadPtr(node, 0x40) || *(DWORD *)(node + 0x30) != pag) continue;
        g_wbp_hits = 0; g_wbp_read = 0; g_wbp_max = nmax > 64 ? 64 : nmax;
        logf_("tgtwbp: npc %llu agent %p node %p (vt %lx) state %d; avatar agent %p", g_nh[i].id, ag, node,
              (unsigned long)(*(DWORD *)node - (DWORD)g_base), st, aag);
        if (aag) *(BYTE **)(node + 0x30) = aag;
        wbp_set((DWORD)(node + 0x30));
        return;
    }
    logf_("tgtwbp: no NPC fighting our player");
}
/* tgtav (on by default, host): an NPC agent's threat scanner FUN_1099a050 (ECX = scanner, scanner+0x34 = agent) rebuilds
 * (thiscall, one stack argument: ret 4) the agent's target list (+0x220, 0x34-byte entries, agent at +0x30) every frame. Other agents get in only through
 * perception checks the avatar does not pass in a town; at the end, in combat (+0x274 3..5, or 2 with fact 7) with
 * fact 0x3F, the global player agent [D+1652108] is always added. In a ceasefire zone (other agent's zone flag 0x02,
 * FUN_10961f10(1)) a perceived agent is taken only if its vf+0xBC (agent+0x94C, "is the player", set only for the
 * player's agent) is 1: why town NPCs fought only our player. While an NPC nearer the avatar than our player is
 * scanned, the avatar's agent has +0x94C = 1 and the global points at it, so that NPC fights the joiner; both are put
 * back right after the scan. Positions are cached per frame on
 * the main thread (the scanner runs on it too). */
static void *g_tgt_orig;
static BYTE *g_tgt_aag;
static float g_tgt_pp[3], g_tgt_ap[3];
static unsigned g_tgt_swaps, g_tgt_calls;
static int __attribute__((thiscall)) tgt_scan_hook(BYTE *sc, void *arg)
{
    typedef int (__attribute__((thiscall)) *orig_t)(BYTE *, void *);
    BYTE *ag = sc ? *(BYTE **)(sc + 0x34) : NULL, *aag = g_tgt_aag;
    DWORD *glob = (DWORD *)(g_base + 0x1652108), was;
    int r;
    g_tgt_calls++;
    {
        /* RE, once: return addresses above us on the stack (a DWORD inside Dunia's code preceded by a call opcode) */
        static int done;
        if (!done && ag && ag != aag) {
            DWORD *sp = (DWORD *)&ag, lo = (DWORD)g_base + 0x1000, hi = (DWORD)g_base + 0xE00000;
            char line[600];
            int k, o = 0;
            done = 1;
            for (k = 0; k < 1200 && o < (int)sizeof line - 12; k++) {
                DWORD v;
                if (IsBadReadPtr(sp + k, 4)) break;
                v = sp[k];
                if (v > lo && v < hi && !IsBadReadPtr((BYTE *)v - 6, 6) && (((BYTE *)v)[-5] == 0xE8 || ((BYTE *)v)[-2] == 0xFF || ((BYTE *)v)[-3] == 0xFF || ((BYTE *)v)[-6] == 0xFF))
                    o += snprintf(line + o, sizeof line - o, " %lx", (unsigned long)(v - (DWORD)g_base));
            }
            line[o] = 0;
            logf_("tgtav: scanner caller chain (stack scan):%s", line);
        }
    }
    if (!g_tgtav || !aag || !ag || ag == aag || ag == (BYTE *)*glob || !*glob) return ((orig_t)g_tgt_orig)(sc, arg);
    {
        typedef float *(__attribute__((thiscall)) *pos_t)(void *, float *);
        float q[4], *v = ((pos_t)(*(void ***)ag)[0x78 / 4])(ag, q), da, db;
        da = (v[0] - g_tgt_pp[0]) * (v[0] - g_tgt_pp[0]) + (v[1] - g_tgt_pp[1]) * (v[1] - g_tgt_pp[1]);
        db = (v[0] - g_tgt_ap[0]) * (v[0] - g_tgt_ap[0]) + (v[1] - g_tgt_ap[1]) * (v[1] - g_tgt_ap[1]);
        if (db >= da) return ((orig_t)g_tgt_orig)(sc, arg);
    }
    {
        BYTE pf = aag[0x94C];
        DWORD rp = g_agupd_real;
        was = *glob; *glob = (DWORD)aag; aag[0x94C] = 1; g_tgt_swaps++; if (!rp) g_agupd_real = was;
        r = ((orig_t)g_tgt_orig)(sc, arg);
        *glob = was; aag[0x94C] = pf; g_agupd_real = rp;
    }
    return r;
}
/* tgtav 2: the agent update FUN_10973490 (thiscall agent, float dt; ret 4; from the AI world tick 95E17A) runs
 * perception, decisions and the AI graph (which calls the threat scanner). Much of it reads the global player agent
 * [D+1652108] directly (where to search, move, aim), so NPCs that had the avatar as a target still went for our player
 * 106 m away (2026-11-17: 88% of scans on the avatar, 3 hits on B). While an NPC nearer the avatar than our player
 * updates, the avatar's agent is the player (global + agent+0x94C); both are restored after the call. */
static void *g_agupd_orig;
static unsigned g_agupd_swaps, g_agupd_calls;
static DWORD g_agupd_real;   /* our player's agent while the global points at the avatar (0 otherwise) */
/* FUN_10963510 (thiscall agent, other agent; ret 4) compares two agents' rank; for the global player agent it reads
 * the player-only component 11649838 (+0x180), which the avatar lacks: A crashed at D+96367D 10 s into a tgtav 2 run
 * (and at D+9635EF in 2026-11 with bIsAI 0). While the avatar is the global, this one function sees our player again,
 * so the avatar is ranked as an ordinary agent. */
static void *g_rank_orig;
static int __attribute__((thiscall)) rank_hook(BYTE *a, BYTE *b)
{
    typedef int (__attribute__((thiscall)) *orig_t)(BYTE *, BYTE *);
    DWORD *glob = (DWORD *)(g_base + 0x1652108), cur;
    int r;
    if (!g_agupd_real) return ((orig_t)g_rank_orig)(a, b);
    cur = *glob; *glob = g_agupd_real;
    r = ((orig_t)g_rank_orig)(a, b);
    *glob = cur;
    return r;
}
static void __attribute__((thiscall)) agupd_hook(BYTE *ag, float dt)
{
    typedef void (__attribute__((thiscall)) *orig_t)(BYTE *, float);
    BYTE *aag = g_tgt_aag;
    DWORD *glob = (DWORD *)(g_base + 0x1652108), was;
    g_agupd_calls++;
    /* joiner: the game recounts its town alarm (+0x198) from its own NPCs every frame; with the fight far away (the host
     * broke the ceasefire 106 m off) none of ours fight, so the alarm set from the host was 0 again when our player's
     * update showed the ceasefire message (FUN_109613a0: no "Escape the cease-fire zone" on B). It is set right before
     * our player agent's update while the host is alarmed. */
    if (g_npc_role == 2 && g_almsync && g_alm_host && ag && ag == (BYTE *)*glob) alm_set(g_alm_zone_rx);
    if (g_tgtav < 2 || !aag || !ag || ag == aag || ag == (BYTE *)*glob || !*glob) { ((orig_t)g_agupd_orig)(ag, dt); return; }
    {
        typedef float *(__attribute__((thiscall)) *pos_t)(void *, float *);
        float q[4], *v = ((pos_t)(*(void ***)ag)[0x78 / 4])(ag, q), da, db;
        da = (v[0] - g_tgt_pp[0]) * (v[0] - g_tgt_pp[0]) + (v[1] - g_tgt_pp[1]) * (v[1] - g_tgt_pp[1]);
        db = (v[0] - g_tgt_ap[0]) * (v[0] - g_tgt_ap[0]) + (v[1] - g_tgt_ap[1]) * (v[1] - g_tgt_ap[1]);
        if (db >= da) { ((orig_t)g_agupd_orig)(ag, dt); return; }
    }
    {
        BYTE pf = aag[0x94C];
        was = *glob; *glob = (DWORD)aag; aag[0x94C] = 1; g_agupd_swaps++; g_agupd_real = was;
        ((orig_t)g_agupd_orig)(ag, dt);
        *glob = was; aag[0x94C] = pf; g_agupd_real = 0;
    }
}
static void tgtav_tick(void)
{
    typedef void *(__attribute__((thiscall)) *gc_t)(void *ent, void *key);
    static DWORD lastlog;
    void *h1 = NULL, *h2 = NULL;
    BYTE *po, *ao, *c2;
    DWORD now = GetTickCount();
    if (!g_npc_role || (g_npc_role == 1 && !g_tgtav)) { g_tgt_aag = NULL; return; }
    if (!g_tgt_orig) {
        static const BYTE pro[6] = { 0x55, 0x8B, 0xEC, 0x83, 0xE4, 0xF8 };
        if (memcmp(g_base + 0x99A050, pro, 6)) { logf_("tgtav: unexpected bytes at 99A050, off"); g_tgtav = 0; return; }
        g_tgt_orig = make_detour(g_base + 0x99A050, 6, (void *)tgt_scan_hook, 1);
        logf_("tgtav: threat scanner hook on 99A050 installed");
    }
    if (!g_rank_orig) {
        static const BYTE pr[8] = { 0x8B, 0x44, 0x24, 0x04, 0x83, 0xEC, 0x10, 0x56 };
        if (memcmp(g_base + 0x963510, pr, 8)) { logf_("tgtav: unexpected bytes at 963510, tgtav 2 off"); g_rank_orig = (void *)1; g_tgtav = 1; }
        else { g_rank_orig = make_detour(g_base + 0x963510, 8, (void *)rank_hook, 1); logf_("tgtav: rank hook on 963510 installed"); }
    }
    if (!g_agupd_orig) {
        /* sub esp,14h; mov eax,[D+1606360] (8 bytes, absolute address: moves with the trampoline unchanged) */
        BYTE pro[8] = { 0x83, 0xEC, 0x14, 0xA1 };
        *(DWORD *)(pro + 4) = (DWORD)g_base + 0x1606360;
        if (memcmp(g_base + 0x973490, pro, 8)) { logf_("tgtav: unexpected bytes at 973490, no agent update hook"); g_agupd_orig = (void *)1; }
        else { g_agupd_orig = make_detour(g_base + 0x973490, 8, (void *)agupd_hook, 1); logf_("tgtav: agent update hook on 973490 installed"); }
    }
    if (g_npc_role != 1) { g_tgt_aag = NULL; return; }
    po = entity_obj(g_net_id, &h1); ao = g_av_id ? entity_obj(g_av_id, &h2) : NULL;
    if (h1) (*(int *)((BYTE *)h1 + 8))--;
    if (h2) (*(int *)((BYTE *)h2 + 8))--;
    c2 = ao ? ((gc_t)(g_base + 0x4E2CC0))(ao, (void *)(g_base + 0xFE4090)) : NULL;
    if (!po || !c2) { g_tgt_aag = NULL; return; }
    memcpy(g_tgt_pp, po + 0x60, 12); memcpy(g_tgt_ap, ao + 0x60, 12);
    {
        /* only a finished agent: 0.3 s after the avatar spawned, its agent had zone flags -1 (not computed) and A
         * crashed at D+7E1B0 (zone recount FUN_1095fd00 reading the pawn data of an agent without a pawn, +0x268) */
        static unsigned long long seen_id;
        static DWORD seen_at;
        BYTE *ag = *(BYTE **)(c2 + 0x14);
        if (g_av_id != seen_id) { seen_id = g_av_id; seen_at = now; }
        g_tgt_aag = ag && !IsBadReadPtr(ag, 0xA00) && *(void **)(ag + 0x268) && *(int *)(ag + 0x99C) != -1 && now - seen_at > 3000 ? ag : NULL;
    }
    if (now - lastlog > 10000 && (g_tgt_swaps || g_agupd_swaps)) { lastlog = now; logf_("tgtav: %u of %u threat scans and %u of %u agent updates took the avatar as the player", g_tgt_swaps, g_tgt_calls, g_agupd_swaps, g_agupd_calls); g_tgt_swaps = g_tgt_calls = g_agupd_swaps = g_agupd_calls = 0; }
}
/* tgtwhy (research): the threat scanner FUN_1099a050 takes another agent only if the NPC perceives it: record in the
 * perception map (agent+0x28C, map at [+0x24], key = other agent+0xC, FUN_10a235c0) with flag bits 0..2 all set and a
 * threat score (+0x44) over agent+0x86C; then zone (FUN_10961f10(1): other in ceasefire zone -> needs vf+0xBC) or army
 * (+0x26C, 3 = neutral; vf+0xC8). Logs that for the avatar and our player, for fighting NPCs within 50 m of the avatar. */
static void tgt_why(void)
{
    typedef void *(__attribute__((thiscall)) *gc_t)(void *ent, void *key);
    typedef char (__attribute__((thiscall)) *find_t)(void *map, DWORD *key, DWORD **rec);
    typedef char (__attribute__((thiscall)) *vb_t)(void *);
    void *h2 = NULL;
    BYTE *ao = g_av_id ? entity_obj(g_av_id, &h2) : NULL, *c2, *who[2];
    int i, k, nn = 0;
    if (h2) (*(int *)((BYTE *)h2 + 8))--;
    c2 = ao ? ((gc_t)(g_base + 0x4E2CC0))(ao, (void *)(g_base + 0xFE4090)) : NULL;
    who[0] = c2 ? *(BYTE **)(c2 + 0x14) : NULL; who[1] = *(BYTE **)(g_base + 0x1652108);
    for (k = 0; k < 2; k++) if (who[k] && !IsBadReadPtr(who[k], 0xA00))
        logf_("tgtwhy %s agent %p: id+C %08lx army %d state %d zone %d/%02x +69C %d vfC8 %d vfBC %d vfCC %d", k ? "player" : "avatar", who[k],
              (unsigned long)*(DWORD *)(who[k] + 0xC), *(int *)(who[k] + 0x26C), *(int *)(who[k] + 0x274), *(int *)(who[k] + 0x998), who[k][0x99C],
              *(int *)(who[k] + 0x69C), ((vb_t)(*(void ***)who[k])[0xC8 / 4])(who[k]), ((vb_t)(*(void ***)who[k])[0xBC / 4])(who[k]), ((vb_t)(*(void ***)who[k])[0xCC / 4])(who[k]));
    if (!who[0] || !who[1]) { logf_("tgtwhy: no avatar agent or player agent"); return; }
    for (i = 0; i < g_nh_n && nn < 8; i++) {
        void *hd = NULL;
        BYTE *o = entity_obj(g_nh[i].id, &hd), *cp, *ag, *map;
        char line[400];
        int len, st;
        float dx, dy;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (!o) continue;
        dx = *(float *)(o + 0x60) - *(float *)(ao + 0x60); dy = *(float *)(o + 0x64) - *(float *)(ao + 0x64);
        if (dx * dx + dy * dy > 2500) continue;
        cp = ((gc_t)(g_base + 0x4E2CC0))(o, (void *)(g_base + 0xFE4090));
        ag = cp ? *(BYTE **)(cp + 0x14) : NULL;
        if (!ag || IsBadReadPtr(ag, 0xA00)) continue;
        st = *(int *)(ag + 0x274);
        map = *(BYTE **)(ag + 0x28C + 0x24);
        len = snprintf(line, sizeof line, "tgtwhy npc %llu %.0f m from the avatar: state %d army %d zone %d/%02x thr %.2f/%.2f", g_nh[i].id,
                       sqrt(dx * dx + dy * dy), st, *(int *)(ag + 0x26C), *(int *)(ag + 0x998), ag[0x99C], *(float *)(ag + 0x868), *(float *)(ag + 0x86C));
        for (k = 0; k < 2 && map; k++) {
            DWORD key = *(DWORD *)(who[k] + 0xC), *rec = NULL;
            char f = ((find_t)(g_base + 0xA235C0))(map, &key, &rec);
            if (f && rec && !IsBadReadPtr(rec, 0x48)) len += snprintf(line + len, sizeof line - len, "; %s flags %08lx:%08lx score %.2f", k ? "player" : "avatar", (unsigned long)rec[1], (unsigned long)rec[0], *(float *)(rec + 0x11));
            else len += snprintf(line + len, sizeof line - len, "; %s not perceived", k ? "player" : "avatar");
        }
        logf_("%s", line);
        nn++;
    }
}
/* perf (on by default, `perf 0` off): time of each probe tick per frame (QueryPerformanceCounter) and the gap between
 * frames; every 10 s one line with the frame count, frames over 50 / 150 ms, the worst gap, and the probe's own worst
 * and average time per frame per tick; a gap over 300 ms is logged at once with what the probe spent in that frame */
/* ---- downed and revived (DWN1) ----
 * Every change of the player's health goes through FUN_10103f30 (thiscall health, float new, 3 args; the setter vf+0x10 of the
 * health object *(counters comp FDF9A8 + 0x44): +0x10 health, +0x14 maximum). While the other player is there, a value of 0 or
 * less for our player is not written: the player goes down instead. Below one bar the game bleeds: D+6A1219 asks for health
 * minus bar / time each frame, and the time comes out as 0 (-inf, dead at once: 7 hits of 52.8 killed with 100 left). With a
 * partner the last bar bleeds away over 15 s instead and can still be healed.
 * Down = on the back (pawn_player_rescue_fall), only looking (action map "lyingdown"), weapon away, no damage, no pill or
 * syringe; the avatar on the other copy falls and lies propped up like a wounded buddy (pawn_buddydown_buddyneutral).
 * The partner within 3.2 m chooses: hold E = heal (3.5 s and one of its syringes, 7 s without one), G = take and drag away
 * (action map "briefing": walking, no weapons), G again = put down. The count waits while dragged.
 * Time over (40, 25, 15 s, the count starts again after 3 minutes on our feet): we are dead (state 3). Our body stays there,
 * we look through the partner's eyes (a camera entity at his avatar; our own player is moved along, hidden under the
 * ground, because the world is streamed around the player and not around the camera). A white medical box appears on the
 * outer wall of the nearest open safe house; the partner presses E there and we wake up inside (the spawn point of
 * SavePoints.domino). The box hangs back to back with the medkit that every safe house has on that wall inside. Both down: the host's player really dies with the buddy rescue
 * blocked, the game over page loads a save and RLD1 takes the joiner along. Without a partner the game's own death stays. */
#define DWN_MAGIC 0x314E5744u      /* "DWN1" */
#define DN_HOLD 3500
typedef struct { unsigned magic; int state, left, help, done, carry, house; } DwnPkt;   /* state 0 up, 1 down, 2 getting up, 3 dead; house: 1 + the safe house where I bring you back; left ms; help: I am healing you (1 with a syringe, 2 without); done ms; carry: I drag you */
static const struct { unsigned long long spawn, house; int world; float p[3], kit[3], kyaw; } g_shouse[] = {
#include "safehouses.h"
};
static int g_downed = 1;           /* downed 0|1 */
static void *g_hpset_orig;
static BYTE *volatile g_dn_hc;     /* our player's health object */
static volatile int g_dn_want, g_dn_die;
static DWORD g_dn_at, g_dn_total, g_dn_up_at, g_dn_last, g_dn_help_t, g_dn_done, g_dn_both_t;
static int g_dn_count;
static int g_dn_map;             /* we pushed an action map: 1 down, 2 healing, 3 dragging */
static volatile int g_dn_healing; /* we heal the other player: 1 with a syringe, 2 without */
static int g_dn_carry;           /* we carry the other player: 1 lifting, 2 standing, 3 walking */
static int g_dn_heal;            /* our part of the syringe scene: 1 asked for, 2 taking him in our arms, 3 holding, 4 injecting, 5 done, 6 leaving */
static int g_dn_heal_syr;
static DWORD g_dn_carried_t;     /* the other player drags us: last packet */
static DwnPkt g_dn_peer;
static DWORD g_dn_peer_t;
static float g_dn_pin[3];
static DWORD g_dn_pin_t;
static int g_dn_blocked;          /* the buddy rescue is blocked for the death of both */
static int g_dn_revive;           /* 1 + the safe house where we bring the dead partner back, until g_dn_revive_t */
static DWORD g_dn_revive_t;
static int g_dn_house;            /* 1 + the safe house to go to after getting up */
static int dn_partner(void)
{
    return g_downed && g_ns && g_ns != INVALID_SOCKET && g_net_rx && !g_peer_bye && GetTickCount() - g_net_lastrx < 8000 && (g_av_id || g_dn_state == 3 || g_dn_peer.state == 3);
}
static int dn_peer_state(void) { return g_dn_peer_t && (int)(GetTickCount() - g_dn_peer_t) < 3000 ? g_dn_peer.state : 0; }
static void __attribute__((thiscall)) hpset_hook(BYTE *hc, float v, int a, int b, void *c)
{
    unsigned from = (unsigned)((BYTE *)__builtin_return_address(0) - g_base);
    if (hc == g_dn_hc && !g_dn_die) {
        float cur = *(float *)(hc + 0x10);
        if (g_dn_healing == 1 && v > cur) return;       /* the syringe clip would heal ourselves */
        if (g_dn_state || g_dn_want) { if (!(v >= cur)) return; }
        else if (!(v > 0.0f) && dn_partner()) {
            if (from == 0x6A1219 && cur > 0.0f) {      /* bleeding in the last bar, see above */
                static DWORD bt;
                DWORD now = GetTickCount(), dt = now - bt;
                if (dt > 1000) logf_("downed: the last bar bleeds, %.0f of %.0f left", cur, *(float *)(hc + 0x14));
                if (dt > 100) dt = 16;
                bt = now;
                v = cur - *(float *)(hc + 0x14) / 5 * dt / 15000.0f;
            }
            if (!(v > 0.0f)) { logf_("downed: health %.1f -> 0 from D+%x", cur, from); g_dn_want = 1; v = 1.0f; }
        }
        if (g_siglog && v < cur && from != 0x6A1219) logf_("hpset: %.1f -> %.1f of %.0f from D+%x", cur, v, *(float *)(hc + 0x14), from);
    }
    ((void (__attribute__((thiscall)) *)(BYTE *, float, int, int, void *))g_hpset_orig)(hc, v, a, b, c);
}
/* called from the signal hook: pill, syringe and wound healing of our player do nothing while it lies */
static int dn_blocks(unsigned hash)
{
    return (g_dn_state == 1 || g_dn_state == 3) && (hash == 0x7C95F3D8u || hash == 0x7C18F540u || hash == 0xDDEB2BBFu);
}
static BYTE *dn_counters(BYTE *me)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    BYTE *cc = ((gcomp_t)(g_base + 0x4E2CC0))(me, (void *)(g_base + 0xFDF9A8));
    return cc && !IsBadReadPtr(cc, 0xF4) ? cc : NULL;
}
static void dn_sethp(float part)
{
    unsigned why = 0x59F2984Fu;
    BYTE *hc = g_dn_hc;
    if (hc && g_hpset_orig) ((void (__attribute__((thiscall)) *)(BYTE *, float, int, int, void *))g_hpset_orig)(hc, *(float *)(hc + 0x14) * part, -1, -1, &why);
}
/* our syringes: inventory comp FDE384, list *(+0x10)+0x4E4 {items, count}, item +0x0C name crc, +0x14 number, +0x18 maximum */
static int *dn_syringes(void)
{
    typedef void *(__attribute__((thiscall)) *gcomp_t)(void *ent, void *key);
    void *h = NULL;
    BYTE *me = g_net_id ? entity_obj(g_net_id, &h) : NULL, *inv, *l, **it;
    unsigned i, n, want = name_crc("syringe");
    if (h) (*(int *)((BYTE *)h + 8))--;
    inv = me ? ((gcomp_t)(g_base + 0x4E2CC0))(me, (void *)(g_base + 0xFDE384)) : NULL;
    if (!inv || IsBadReadPtr(inv + 0x10, 4) || !(l = *(BYTE **)(inv + 0x10)) || IsBadReadPtr(l + 0x4E4, 8)) return NULL;
    it = *(BYTE ***)(l + 0x4E4); n = *(unsigned *)(l + 0x4E8);
    if (n > 256 || IsBadReadPtr(it, n * 4)) return NULL;
    for (i = 0; i < n; i++) if (it[i] && !IsBadWritePtr(it[i], 0x20) && *(unsigned *)(it[i] + 0xC) == want) return (int *)(it[i] + 0x14);
    return NULL;
}
static int ent_ms_now(BYTE *obj)
{
    const unsigned *v = obj ? npc_animvars(obj) : NULL;
    return v ? *(const int *)((const BYTE *)v - 0x10 + 0x220) : -1;
}
static void ent_ms_id(BYTE *obj, int id, float from)
{
    BYTE *ac = obj ? ((BYTE *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(obj, (void *)(g_base + 0xFDF190)) : NULL;
    if (ac && id >= 0) ((void (__attribute__((thiscall)) *)(void *, int, int, int, float))(g_base + 0x51F500))(ac, id, 0, 1, from);
}
/* A two-person clip on both bodies at once, as the state event does for clips of the kind "sync" (FUN_10ce98e0):
 * FUN_10521eb0(leader's animation component, movement id, partner's component, force, displacement). lead: 0 us, 1 the avatar */
static BYTE *ent_anim(unsigned long long id)
{
    void *h = NULL;
    BYTE *o = id ? entity_obj(id, &h) : NULL;
    if (h) (*(int *)((BYTE *)h + 8))--;
    return o ? ((BYTE *(__attribute__((thiscall)) *)(void *, void *))(g_base + 0x4E2CC0))(o, (void *)(g_base + 0xFDF190)) : NULL;
}
static int ms_pair(int lead, const char *name, int disp)
{
    BYTE *me = ent_anim(g_net_id), *av = ent_anim(g_av_id);
    void *h = NULL;
    BYTE *o = entity_obj(g_net_id, &h);
    int id, sync;
    if (h) (*(int *)((BYTE *)h + 8))--;
    if (!me || !av || !o) return 0;
    ent_movement(o, name);
    id = ms_id_of(name);
    sync = id >= 0 && (((unsigned (__attribute__((cdecl)) *)(int))(g_base + 0x51F5A0))(id) & 0xFF);
    logf_("mspair: %s -> %x, two-person %d, %s leads", name, id, sync, lead ? "avatar" : "we");
    if (!sync) return 0;
    ((void (__attribute__((thiscall)) *)(void *, int, void *, int, int))(g_base + 0x521EB0))(lead ? av : me, id, lead ? me : av, 1, disp);
    return 1;
}
static BYTE *ent_of(unsigned long long id)
{
    void *h = NULL;
    BYTE *o = id ? entity_obj(id, &h) : NULL;
    if (h) (*(int *)((BYTE *)h + 8))--;
    return o;
}
static char g_msh[2][64];        /* 0 our player, 1 the avatar */
static void ms_hold(int who, const char *name)
{
    int i = 0;
    if (name) for (; i < 63 && name[i] > ' '; i++) g_msh[who][i] = name[i];
    g_msh[who][i] = 0;
    logf_("mshold %s: %s", who ? "avatar" : "me", i ? g_msh[who] : "off");
}
static void ms_hold_tick(DWORD now)
{
    static DWORD ask[2];
    static unsigned cnt[2];
    int w;
    for (w = 0; w < 2; w++) {
        void *h = NULL;
        BYTE *o;
        int id, cur;
        if (!g_msh[w][0] || now - ask[w] < 100) continue;
        o = entity_obj(w ? g_av_id : g_net_id, &h);
        if (h) (*(int *)((BYTE *)h + 8))--;
        if (!o) continue;
        ent_movement(o, g_msh[w]);
        id = ms_id_of(g_msh[w]); cur = ent_ms_now(o); ask[w] = now;
        if (id < 0 || cur == id) continue;
        if (cnt[w]++ < 60) logf_("mshold %s: was %x, %s again", w ? "avatar" : "me", cur, g_msh[w]);
        ent_ms_id(o, id, 0.0f);
    }
}
/* weapon away and another set of keys, or back */
static void dn_map(int what)
{
    static const char *nm[4] = { "", "lyingdown", "lyingdown", "briefing" };
    char code[160], out[64];
    if (what == g_dn_map) return;
    if (g_dn_map) { snprintf(code, sizeof code, "PopPlayerActionMap('%s') __out = 'ok'", nm[g_dn_map]); lua_eval(code, out, sizeof out); logf_("downed: keys back from %s: %s", nm[g_dn_map], out); }
    if (what) snprintf(code, sizeof code, "%s PushPlayerActionMap('%s') __out = 'ok'", g_dn_map ? "" : "HolsterWeapon()", nm[what]);
    else snprintf(code, sizeof code, "DrawWeapon() __out = 'ok'");
    lua_eval(code, out, sizeof out);
    logf_("downed: keys %s: %s", what ? nm[what] : "normal, weapon drawn", out);
    g_dn_map = what;
}
static void dn_send(void)
{
    extern int dn_helping(void);
    DwnPkt k = { DWN_MAGIC, g_dn_state, g_dn_state == 1 ? (int)(g_dn_total - (GetTickCount() - g_dn_at)) : 0, dn_helping(), (int)g_dn_done, g_dn_carry, (int)(g_dn_revive_t - GetTickCount()) > 0 ? g_dn_revive : 0 };
    sendto(g_ns, (char *)&k, sizeof k, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
}
static int key_down(int scan, int vk)
{
    DWORD pid = 0;
    if (g_vk_stage && g_vk_key == scan) return 1;
    GetWindowThreadProcessId(GetForegroundWindow(), &pid);
    return pid == GetCurrentProcessId() && (GetAsyncKeyState(vk) & 0x8000) != 0;
}
static float dn_peer_dist(void)
{
    void *h = NULL;
    BYTE *me = g_net_id ? entity_obj(g_net_id, &h) : NULL;
    float d[3];
    int i;
    if (h) (*(int *)((BYTE *)h + 8))--;
    if (!me) return 999;
    for (i = 0; i < 3; i++) d[i] = *(float *)(me + 0x60 + 4 * i) - g_remote.pos[i];
    return sqrtf(d[0] * d[0] + d[1] * d[1] + d[2] * d[2]);
}
/* packet: low nibble 1 with a syringe / 2 without, high nibble the step of the scene (g_dn_heal) */
int dn_helping(void)
{
    return g_dn_heal ? (g_dn_heal << 4) | (g_dn_heal_syr ? 1 : 2) : 0;
}
static void dn_back(int house, DWORD now);
static void dn_rx(const DwnPkt *k)
{
    int was = dn_peer_state();
    DWORD now = GetTickCount();
    g_dn_peer = *k; g_dn_peer_t = now | 1;
    if (k->state != was) {
        logf_("downed: the other player %s", k->state == 1 ? "is down" : k->state == 2 ? "gets up" : k->state == 3 ? "is dead" : "is on its feet");
        if (k->state == 1) notice_player(g_peer_nick, L"ранен! Подойдите к нему");
        if (k->state == 3) notice_player(g_peer_nick, L"погиб. Верните его у убежища: белая аптечка на стене");
        if (was == 3 && k->state != 3) g_dn_revive_t = now;
    }
    if (g_dn_state == 3 && !g_dn_die && k->house > 0 && k->house <= (int)(sizeof g_shouse / sizeof *g_shouse)) {
        logf_("downed: the partner brings us back at safe house %d", k->house - 1);
        dn_back(k->house - 1, now);
    }
    if (g_dn_state == 1 && k->help) {
        if (g_dn_help_t && now - g_dn_help_t < 1000) g_dn_at += now - g_dn_help_t;      /* the count waits */
        else { logf_("downed: the partner heals us (%s)", (k->help & 15) == 2 ? "no syringe" : "syringe"); notice_w(L"Напарник вас лечит"); }
        if (k->help >> 4 == 5) g_dn_done = DN_HOLD;
        g_dn_help_t = now | 1;
    }
    if (g_dn_state == 1 && k->carry) {
        if (!g_dn_carried_t) { logf_("downed: the partner drags us"); notice_w(L"Напарник вас несёт"); }
        g_dn_carried_t = now | 1;
    }
}
static void dn_move(float x, float y, float z)
{
    void *h = NULL;
    BYTE *me = entity_obj(g_net_id, &h);
    if (h) (*(int *)((BYTE *)h + 8))--;
    if (!g_bodymat || IsBadWritePtr(g_bodymat, 0x40) || *(unsigned *)g_body != (unsigned)(g_base + RVA_BODY_VTABLE)) return;
    *(float *)(g_bodymat + 0x30) = x; *(float *)(g_bodymat + 0x34) = y; *(float *)(g_bodymat + 0x38) = z;
    if (me) { *(float *)(me + 0x60) = x; *(float *)(me + 0x64) = y; *(float *)(me + 0x68) = z; }
}
/* the nearest safe house of this map: an open one, or any when none is open */
static int dn_house(const float *p, int quiet)
{
    int i, pass, best = -1, world;
    BYTE *m = mis_mgr();
    world = m && *(int *)(m + 0x40) > 1 ? 2 : 1;
    for (pass = 0; pass < 2 && best < 0; pass++) {
        float bd = 1e12f;
        for (i = 0; i < (int)(sizeof g_shouse / sizeof *g_shouse); i++) {
            float dx = g_shouse[i].p[0] - p[0], dy = g_shouse[i].p[1] - p[1], d = dx * dx + dy * dy;
            if (g_shouse[i].world != world || d >= bd) continue;
            if (!pass) {
                char code[160], out[16];
                snprintf(code, sizeof code, "__out = tostring(CFCXRegionManager_GetInstance():IsSafeHouseLocked('%llu'))", g_shouse[i].house);
                lua_eval(code, out, sizeof out);
                if (strcmp(out, "0")) continue;
            }
            bd = d; best = i;
        }
        if (!quiet) logf_("downed: nearest %s safe house in world %d: %d, %.0f m", pass ? "(any)" : "open", world, best, best < 0 ? 0 : sqrtf(bd));
    }
    return best;
}
#define DN_STAND "pawn_generic_movement"      /* the move state of standing and walking */
static void dn_get_up(DWORD now, float part)
{
    void *h = NULL;
    BYTE *me = entity_obj(g_net_id, &h);
    if (h) (*(int *)((BYTE *)h + 8))--;
    g_dn_state = 2; g_dn_up_at = now | 1; g_dn_done = 0;
    dn_sethp(part);
    ent_ms_id(me, ms_id_of(DN_STAND), 0.0f);
    dn_map(0);
}
/* ---- dead: the partner's eyes and the box at the safe house ---- */
static unsigned long long dn_spawn(const char *arch, float x, float y, float z, float yaw)
{
    char code[240], out[64];
    unsigned long long id;
    snprintf(code, sizeof code, "__out = tostring(SpawnEntityFromArchetype('%s', %.3f, %.3f, %.3f, 0, 0, %.1f))", arch, x, y, z, yaw);
    lua_eval(code, out, sizeof out);
    id = strtoull(out, NULL, 10);
    if (id == ~0ull) id = 0;
    logf_("downed: %s at %.1f %.1f %.1f: %llu", arch, x, y, z, id);
    return id;
}
static void dn_unspawn(unsigned long long *id)
{
    char code[96], out[32];
    if (!*id) return;
    snprintf(code, sizeof code, "RemoveEntity('%llu') __out = 'ok'", *id);
    lua_eval(code, out, sizeof out);
    *id = 0;
}
static unsigned long long g_dn_cam, g_dn_box;
static int g_dn_boxh = -1;
static float g_dn_eye[3] = { 1.62f, 1.05f, 0.12f };      /* camera: standing, crouched, ahead of the partner's feet */
static float g_dn_cyaw, g_dn_cpitch;
static void dn_eyes_off(void)
{
    char out[32];
    if (!g_dn_cam) return;
    lua_eval("SwitchCamera(0, '0') __out = 'ok'", out, sizeof out);
    dn_unspawn(&g_dn_cam);
    logf_("downed: our own eyes again");
}
/* every frame while dead: the camera at the partner's eyes, our hidden player below him */
static void dn_eyes(DWORD now)
{
    static DWORD last, tried;
    static float q[4] __attribute__((aligned(16))), eye;
    BYTE *av = ent_of(g_av_id), *cam;
    const float *o = av ? (const float *)(av + 0x60) : g_remote.pos;
    float dt = (now - last) / 1000.0f, k, want, p[3], yaw, pitch, d, c[3];
    last = now;
    if (!o[0] && !o[1]) return;
    yaw = g_av_mem ? np_dq(g_av_mem + 0xC0, 360) : 0; pitch = g_av_mem ? np_dq(g_av_mem + 0xAC, 360) : 0;
    if (pitch > 3.14159f) pitch -= 6.28319f;
    want = g_rx_ext.valid && g_rx_ext.s11c == 1 ? g_dn_eye[1] : g_dn_eye[0];
    if (!g_dn_cam) {
        char code[96], out[32];
        if (now - tried < 1000) return;
        tried = now; eye = want; g_dn_cyaw = yaw; g_dn_cpitch = pitch;
        g_dn_cam = dn_spawn("cameras.Camera.Cinematic", o[0], o[1], o[2] + eye, 0);
        if (!g_dn_cam) return;
        snprintf(code, sizeof code, "SwitchCamera(1, '%llu') __out = 'ok'", g_dn_cam);
        lua_eval(code, out, sizeof out);
        logf_("downed: we look through the partner's eyes");
    }
    k = dt > 0.2f ? 1.0f : 1.0f - expf(-dt * 18.0f);        /* the view angles come 20 times a second */
    d = yaw - g_dn_cyaw; while (d > 3.14159f) d -= 6.28319f; while (d < -3.14159f) d += 6.28319f;
    g_dn_cyaw += d * k; g_dn_cpitch += (pitch - g_dn_cpitch) * k; eye += (want - eye) * k;
    memcpy(p, o, sizeof p);
    c[0] = p[0] - sinf(g_dn_cyaw) * g_dn_eye[2]; c[1] = p[1] + cosf(g_dn_cyaw) * g_dn_eye[2]; c[2] = p[2] + eye;
    cam = ent_of(g_dn_cam);
    if (cam) {
        float sz = sinf(g_dn_cyaw / 2), cz = cosf(g_dn_cyaw / 2), sx = sinf(g_dn_cpitch / 2), cx = cosf(g_dn_cpitch / 2);
        q[0] = cz * sx; q[1] = sz * sx; q[2] = sz * cx; q[3] = cz * cx;       /* turn about z after the tilt about x */
        ((void (__attribute__((thiscall)) *)(void *, const float *, int))(g_base + 0x4DF660))(cam, q, 0);
        ((void (__attribute__((thiscall)) *)(void *, float, float, float))(g_base + 0x4E01B0))(cam, c[0], c[1], c[2]);
    }
    dn_move(p[0], p[1], p[2] - 4.0f);
}
static void dn_dead(DWORD now, BYTE *me)
{
    int i;
    for (i = 0; i < 3; i++) g_dn_corpse[i] = *(float *)(me + 0x60 + 4 * i);
    g_dn_cdir[0] = *(float *)(me + 0x30); g_dn_cdir[1] = *(float *)(me + 0x34);
    g_dn_state = 3; g_dn_at = now; g_dn_done = 0; g_dn_both_t = 0; g_dn_carried_t = 0;
    dn_sethp(1.0f);              /* no red screen over the partner's view; nothing can hurt us now */
    logf_("downed: nobody came, our body stays at %.1f %.1f %.1f", g_dn_corpse[0], g_dn_corpse[1], g_dn_corpse[2]);
    notice_w(L"Вы погибли. Напарник может вернуть вас у убежища");
    dn_send();
}
/* up again inside the safe house: the rest is done by state 2 of dn_tick */
static void dn_back(int house, DWORD now)
{
    memcpy(g_dn_pin, g_shouse[house].p, sizeof g_dn_pin); g_dn_pin[2] += 0.3f; g_dn_house = house + 1; g_dn_pin_t = 0;
    dn_get_up(now, 1.0f);
    dn_send();
}
/* the medical box on the outer wall, on both copies while one of us is dead */
static void dn_box(DWORD now, BYTE *me)
{
    static DWORD t;
    const float *at = g_dn_state == 3 ? g_remote.pos : (const float *)(me + 0x60);
    int i;
    if (g_dn_state != 3 && dn_peer_state() != 3) { if (g_dn_box) { dn_unspawn(&g_dn_box); logf_("downed: box removed"); } g_dn_boxh = -1; return; }
    if (now - t < 1500 && g_dn_boxh >= 0) return;
    t = now;
    i = dn_house(at, 1);
    if (i != g_dn_boxh) { dn_unspawn(&g_dn_box); g_dn_boxh = i; logf_("downed: the box belongs to safe house %d", i); }
    if (i >= 0) {
        float a = g_shouse[i].kyaw / 57.29578f, dx = g_shouse[i].kit[0] - at[0], dy = g_shouse[i].kit[1] - at[1], d = dx * dx + dy * dy;
        if (g_dn_box && d > 150.0f * 150.0f) dn_unspawn(&g_dn_box);
        if (!g_dn_box && d < 100.0f * 100.0f)
            g_dn_box = dn_spawn("IGE_Archetypes.Multiplayer.MedKit", g_shouse[i].kit[0] - 0.35f * sinf(a), g_shouse[i].kit[1] + 0.35f * cosf(a), g_shouse[i].kit[2], g_shouse[i].kyaw + 180.0f);
    }
}
/* the living player's side: E at the box; a reminder of the way now and then */
static void dn_box_use(DWORD now, BYTE *me, int ep)
{
    static DWORD near_t, far_t;
    float dx, dy, dz, d;
    if (dn_peer_state() != 3 || g_dn_boxh < 0) { far_t = now; return; }
    dx = g_shouse[g_dn_boxh].kit[0] - 0.35f * sinf(g_shouse[g_dn_boxh].kyaw / 57.29578f) - *(float *)(me + 0x60);
    dy = g_shouse[g_dn_boxh].kit[1] + 0.35f * cosf(g_shouse[g_dn_boxh].kyaw / 57.29578f) - *(float *)(me + 0x64); dz = g_shouse[g_dn_boxh].kit[2] - *(float *)(me + 0x68);
    d = sqrtf(dx * dx + dy * dy);
    if (d < 3.0f && dz > -1.0f && dz < 3.5f) {
        if (ep && (int)(g_dn_revive_t - now) <= 0) {
            g_dn_revive = g_dn_boxh + 1; g_dn_revive_t = now + 3000;
            logf_("downed: we bring the partner back at safe house %d", g_dn_boxh);
            notice_w(L"Напарник возвращается в убежище");
            dn_send();
        } else if (now - near_t > 4000 && (int)(g_dn_revive_t - now) <= 0) { near_t = now; notice_w(L"E - вернуть напарника"); }
    } else if (now - far_t > 20000) {
        wchar_t w[140];
        far_t = now;
        _snwprintf(w, 139, L"Напарник погиб. Ближайшее убежище: %.0f м, белая аптечка на стене снаружи", d); w[139] = 0;
        notice_w(w);
    }
}
/* a save made while we are hidden under the partner would start there: not while dead */
static void *g_dnsave_orig;
static void __stdcall dnsave_hook(char a)
{
    if (g_dn_state == 3 && !g_dn_die) { logf_("downed: no save while we are dead"); notice_w(L"Сохранить нельзя: вы погибли"); return; }
    ((void (__stdcall *)(char))g_dnsave_orig)(a);
}
#define DN_EXPIRE "pawn_hmrhealth_lyingexpire"
#define DN_C_ENTRY "pawn_buddydown_cradleentry"
#define DN_C_IDLE "pawn_buddydown_cradleidle"
#define DN_C_HEAL "pawn_buddydown_cradlegetheal"
#define DN_K_LIFT "pawn_hmrhealth_lyingtocarry"
#define DN_K_IDLE "pawn_hmrhealth_carryidle"
#define DN_K_WALK "pawn_hmrhealth_carrywalk"
#define DN_K_DROP "pawn_hmrhealth_carrydrop"
#define DN_INJ "pawn_hmrhealth_healinjured"
static const char *const g_dn_clips[] = { "pawn_player_rescue_fall", "pawn_hmrhealth_standtoknee", "pawn_hmrhealth_kneeexpire", "pawn_buddydown_buddyneutral", "pawn_buddydown_buddycall",
    DN_C_ENTRY, DN_C_IDLE, DN_C_HEAL, "pawn_buddydown_cradleexit", DN_K_LIFT, DN_K_IDLE, DN_K_WALK, DN_K_DROP, DN_INJ, DN_EXPIRE };
/* the avatar of a downed player: falls to its knees, onto its back, then lies propped up and calls now and then. The avatar's own
 * state machine asks for its standing clip again at times, so ours is asked for whenever another one shows */
static void dn_avatar(DWORD now)
{
    static DWORD t0, ask, call_t;
    static int last;
    void *h = NULL;
    BYTE *av = g_av_id ? entity_obj(g_av_id, &h) : NULL;
    int want, id, ps = dn_peer_state(), down = ps == 1 || ps == 3;
    DWORD t;
    if (h) (*(int *)((BYTE *)h + 8))--;
    if (!av) { t0 = 0; return; }
    if (!down) {
        if (t0) { logf_("downed: avatar up, body %x -> %x", ent_ms_now(av), ms_id_of(DN_STAND)); ent_ms_id(av, ms_id_of(DN_STAND), 0.0f); t0 = 0; }
        return;
    }
    if (g_dn_heal || g_dn_carry) { if (t0) t0 = (now - 5000) | 1; last = 0; return; }
    if (ps == 3) {                   /* dead: lies still; the clip ends and is held at its last moment */
        static DWORD dead_t;
        id = ms_id_of(DN_EXPIRE);
        if (last != 9 || (ent_ms_now(av) != id && now - ask > 150)) {
            if (last != 9) { dead_t = now; logf_("downed: avatar is dead (body was %x)", ent_ms_now(av)); }
            ent_ms_id(av, id, last != 9 || now - dead_t < 1000 ? 0.0f : 30.0f);
            last = 9; ask = now; t0 = (now - 5000) | 1;
        }
        return;
    }
    if (!t0) { t0 = now | 1; last = 0; call_t = now; logf_("downed: avatar falls (body was %x)", ent_ms_now(av)); }
    t = now - t0;
    want = t < 1100 ? 1 : t < 2400 ? 2 : 3;
    if (want == 3 && now - call_t > 9000) { if (now - call_t > 12000) call_t = now; else want = 4; }
    id = ms_id_of(g_dn_clips[want]);
    if (want != last || (ent_ms_now(av) != id && now - ask > 150)) {
        static unsigned n;
        if (want == last && (n++ < 20 || !(n % 100))) logf_("downed: avatar body was %x, %s again (%u)", ent_ms_now(av), g_dn_clips[want], n);
        last = want; ask = now;
        ent_ms_id(av, id, 0.0f);
    }
}
/* ---- the game's own two-person scenes (kb/hits-damage.md). The healer's side of the syringe scene is the player's own state graph
 * (BuddyDown_CradleEntry, _HealBuddy, _Exit); carrying is the pair of NPC clips pawn_hmrhealth_*: the wounded man plays his half,
 * tied to us like HMRAttachVictim does, while our own body keeps walking freely */
static void dn_signal(unsigned crc)
{
    typedef void *(__attribute__((thiscall)) *tags_t)(void *pawn);
    typedef void (__attribute__((thiscall)) *ev_t)(void *tags, unsigned crc);
    BYTE *pw = pawn_comp_of(g_net_id);
    void *tags = pw ? ((tags_t)(*(void ***)pw)[0x78 / 4])(pw) : NULL;
    if (tags) ((ev_t)(g_base + 0x29DA10))(tags, crc);
    logf_("downed: signal %08x%s", crc, tags ? "" : " (no pawn)");
}
static float g_dn_tiep[3] = { -0.38f, 0.0f, -0.1f };    /* the man on our shoulder, off the place in the clip: right, ahead, up */
static float g_dn_vdock[4] = { -0.7f, 0.4f, 0.0f, 270.0f };  /* the healer seen by the wounded man: right, ahead, up, turn */
/* the avatar tied to our player: 1 at our left shoulder (carried), 2 kneeling at our left (he heals us); 0 = free again */
static void dn_tie(int on)
{
    static float q[4] __attribute__((aligned(16)));
    static const unsigned bone = 0xFFFFFFFFu;
    const float *p;
    float a;
    void *ah = NULL, *mh = NULL;
    BYTE *av = g_av_id ? entity_obj(g_av_id, &ah) : NULL, *me = entity_obj(g_net_id, &mh);
    if (mh) (*(int *)((BYTE *)mh + 8))--;
    if (!av || !me || !ah || !on) {
        if (ah) (*(int *)((BYTE *)ah + 8))--;
        if (av && me) ((void (__attribute__((thiscall)) *)(BYTE *, unsigned, unsigned))(g_base + 0x4E01D0))(me, (unsigned)g_av_id, (unsigned)(g_av_id >> 32));
        return;
    }
    p = on == 1 ? g_dn_tiep : g_dn_vdock;
    a = on == 1 ? 0 : g_dn_vdock[3] / 57.29578f / 2;
    q[0] = q[1] = 0; q[2] = sinf(a); q[3] = cosf(a);
    ((void (__attribute__((thiscall)) *)(void *, void *, const unsigned *, int, int))(g_base + 0x4E11B0))(me, ah, &bone, 0, 0);   /* takes the reference */
    ((void (__attribute__((thiscall)) *)(void *, const float *, int))(g_base + 0x4DF660))(av, q, 0);
    ((void (__attribute__((thiscall)) *)(void *, float, float, float))(g_base + 0x4E01B0))(av, p[0], p[1], p[2]);
    /* the network position, still written every frame, agrees with the tie */
    g_av_dockp[0] = p[1]; g_av_dockp[1] = -p[0]; g_av_dockp[2] = p[2]; g_av_dockp[3] = 0; g_av_dock = 1;
}
/* 1 lifting, 2 standing, 3 walking, 4 putting down */
static const char *const g_dn_cclip[5] = { "", DN_K_LIFT, DN_K_IDLE, DN_K_WALK, DN_K_DROP };
static float g_dn_cspeed = 1.5f;     /* m/s with a man on the shoulder, 0 = no limit */
static float g_dn_cpos[3] = { -0.1f, -0.95f, 0.1f };      /* the carried man sees it from here: right, ahead, up of the carrier */
/* the next clip of the carried man; our own body goes on walking */
static void dn_carry_clip(BYTE *me, int step)
{
    ms_pair(1, g_dn_cclip[step], 1);      /* the leading half is the wounded man, the other one carries */
    ent_ms_id(me, ms_id_of(DN_STAND), 0.0f);
    g_dn_carry = step;
}
static void dn_drop(const char *why)
{
    if (!g_dn_carry) return;
    logf_("downed: put down (%s)", why);
    g_dn_carry = 0; g_av_dock = 0;
    dn_tie(0); pair_link(0);
    dn_map(0); dn_send();
}
static void dn_heal_end(const char *why, int leave)
{
    if (!g_dn_heal) return;
    logf_("downed: syringe scene over (%s)", why);
    if (leave) dn_signal(0x290A5536u);      /* BuddyDown_Exit */
    g_dn_heal = 0; g_av_dock = 0; pair_link(0);
    dn_send();
}
/* the healer's side, every tick */
static void dn_heal_tick(DWORD now, BYTE *me, int ps)
{
    static DWORD t;
    static int last;
    int cur = ent_ms_now(me), in = cur >= 0 && (cur == ms_id_of(DN_C_ENTRY) || cur == ms_id_of(DN_C_IDLE) || cur == ms_id_of(DN_C_HEAL));
    if (!g_dn_heal) { last = 0; return; }
    if (g_dn_heal != last) { last = g_dn_heal; t = now; }
    if (!dn_partner()) { dn_heal_end("the partner is gone", in); return; }
    if (ps != 1) { dn_heal_end(g_dn_heal >= 5 ? "healed" : "no longer down", in && g_dn_heal != 5); return; }
    switch (g_dn_heal) {
    case 1:
        if (cur == ms_id_of(DN_C_ENTRY)) g_dn_heal = 2;
        else if (now - t > 2000) { dn_heal_end("the scene did not start", 0); return; }
        break;
    case 2:
        if (cur == ms_id_of(DN_C_IDLE)) { g_dn_heal = 3; if (g_dn_heal_syr) dn_signal(0x8E9E0DEAu); }      /* BuddyDown_HealBuddy */
        else if (!in || now - t > 15000) { dn_heal_end("broken off", in); return; }
        break;
    case 3:
        if (cur == ms_id_of(DN_C_HEAL)) {
            int *sy = dn_syringes();
            if (sy && *sy > 0) { (*sy)--; logf_("downed: syringes %d left", *sy); }
            g_dn_heal = 4;
        } else if (!g_dn_heal_syr && now - t > 5000) { dn_signal(0x290A5536u); g_dn_heal = 5; }
        else if (!in || now - t > 9000) { dn_heal_end("broken off", in); return; }
        break;
    case 4:
        if (cur != ms_id_of(DN_C_HEAL) || now - t > 15000) g_dn_heal = 5;
        break;
    case 5:
        if (now - t > 2500) { dn_heal_end("no answer", 0); return; }
        break;
    }
    if (g_dn_heal != last) { logf_("downed: syringe scene step %d, clip %x, after %lu ms", g_dn_heal, cur, now - t); dn_send(); }
}
/* the wounded man's side. Healed: we lie as before and the partner's avatar kneels over us - the syringe clips have a healer
 * for the first person only, seen from outside he would stand like a dummy. Carried: our own body stands (1 = do not lie
 * down) and goes along, the avatar walks as it does. */
static int g_dn_vmode;               /* 1 healed, 2 carried */
static int dn_victim(DWORD now, BYTE *me)
{
#define mode g_dn_vmode
    static int step;
    static DWORD t;
    BYTE *av = ent_of(g_av_id);
    int want = g_dn_carried_t ? 2 : g_dn_help_t && (int)(now - g_dn_help_t) < 600 && g_dn_peer.help >> 4 >= 2 ? 1 : 0;
    if (!av || g_dn_state != 1) want = 0;
    if (want != mode) {
        if (mode == 1) dn_tie(0);
        if (mode) { g_av_dock = 0; pair_link(0); if (av) ent_ms_id(av, ms_id_of(DN_STAND), 0.0f); }
        if (want) pair_link(1);
        if (want == 1) dn_tie(2);
        if (want == 2) ent_ms_id(me, ms_id_of(DN_STAND), 0.0f);
        logf_("downed: our side: %s", want == 1 ? "the partner works on us" : want == 2 ? "we are carried" : "the partner let us go");
        mode = want; t = 0; step = 0;
    }
    /* his half of the pair, played on both bodies and ours put back at once: our half would lock the camera */
    if (mode) {
        int c = g_dn_peer.carry, id;
        const char *nm = mode == 1 ? DN_INJ : g_dn_cclip[c >= 1 && c <= 4 ? c : 2];
        id = ms_id_of(nm);
        if (!t || (now - t > 300 && (ent_ms_now(av) != id || step != id))) {
            ms_pair(0, nm, 1);
            if (mode == 1) ent_ms_id(me, ms_id_of(g_dn_clips[0]), 3.0f); else ent_ms_id(me, ms_id_of(DN_STAND), 0.0f);
            t = now | 1; step = id;
        }
        if (mode == 2) {             /* a standing body does not turn by itself under a forced clip: face where he faces */
            static float q[4] __attribute__((aligned(16)));
            float a = atan2f(g_remote.dir[1], g_remote.dir[0]) / 2;        /* dir is his right */
            q[0] = q[1] = 0; q[2] = sinf(a); q[3] = cosf(a);
            ((void (__attribute__((thiscall)) *)(void *, const float *, int))(g_base + 0x4DF660))(av, q, 0);
            {   /* nor does it walk off an error of the place: pull it to the network one */
                const float *c = (const float *)(av + 0x60);
                float dx = g_remote.pos[0] - c[0], dy = g_remote.pos[1] - c[1], dz = g_remote.pos[2] - c[2], l = sqrtf(dx * dx + dy * dy), k = l > 2.0f ? 1.0f : 0.08f;
                if (l > 0.05f) ((void (__attribute__((thiscall)) *)(void *, float, float, float))(g_base + 0x4E01B0))(av, c[0] + dx * k, c[1] + dy * k, c[2] + dz * k);
            }
        }
    }
    return mode == 2;
#undef mode
}
/* The avatar is in one of these scenes or has just left it: a weapon drawn now would be lost, the next forced clip of the body
 * throws the draw away and the hands stay empty */
static int dn_busy(DWORD now)
{
    static DWORD t;
    if (dn_peer_state() == 1 || dn_peer_state() == 3 || g_dn_heal || g_dn_carry || g_dn_vmode) t = now | 1;
    return t && (int)(now - t) < 900;
}
static void dn_tick(DWORD now)
{
    static const BYTE pro[9] = { 0xF3, 0x0F, 0x10, 0x4C, 0x24, 0x04, 0x83, 0xEC, 0x50 };
    static DWORD fall_t, tell_t, near_t, load_t;
    static int fall_id = -1;
    void *h = NULL;
    BYTE *me, *cc;
    char out[64];
    ms_hold_tick(now);
    if (!g_hpset_orig && g_base && g_ns && g_ns != INVALID_SOCKET) {
        if (memcmp(g_base + 0x103F30, pro, sizeof pro)) { logf_("downed: unexpected code at 103F30, off"); g_hpset_orig = (void *)1; g_downed = 0; }
        else { g_hpset_orig = make_detour(g_base + 0x103F30, 9, (void *)hpset_hook, 1); logf_("downed: health setter hook on 103F30 installed"); }
        if (*(WORD *)(g_base + 0x735F20) == 0xEC81) g_dnsave_orig = make_detour(g_base + 0x735F20, 6, (void *)dnsave_hook, 1);
    }
    me = player_ready(g_net_id) ? entity_obj(g_net_id, &h) : NULL;
    if (h) (*(int *)((BYTE *)h + 8))--;
    if (g_dn_vmode && g_dn_state != 1 && me) dn_victim(now, me);      /* lifted or dead: the partner is let go */
    cc = me ? dn_counters(me) : NULL;
    if (!cc) {     /* loading, menu, dead: a new start */
        if (g_dn_hc || g_dn_state) logf_("downed: our player is gone, state %d ends", g_dn_state);
        g_dn_hc = NULL; g_dn_state = g_dn_want = g_dn_die = 0; g_dn_both_t = g_dn_pin_t = 0; g_dn_house = 0; g_dn_carry = g_av_dock = g_dn_heal = 0; g_dn_cam = g_dn_box = 0; g_dn_boxh = -1; g_dn_revive_t = now;
        return;
    }
    g_dn_hc = *(BYTE **)(cc + 0x44);
    if (g_dn_blocked && !g_dn_die) { g_dn_blocked = 0; lua_eval("UnblockBuddyRescue() __out = 'ok'", out, sizeof out); logf_("downed: loaded, buddy rescue free again: %s", out); }
    if (!g_ns || g_ns == INVALID_SOCKET || !g_downed || (!g_dn_state && !g_dn_want && !g_dn_peer_t && !dn_partner())) return;
    if (g_dn_map && !g_dn_state && !g_dn_carry) dn_map(0);      /* a load in between */
    if (now - load_t > 2000) {       /* the clips stay loaded while there is a partner */
        int i;
        load_t = now;
        for (i = 0; i < (int)(sizeof g_dn_clips / sizeof *g_dn_clips); i++) ent_movement(me, g_dn_clips[i]);
    }
    if (g_dn_want) {
        static const DWORD bleed[3] = { 40000, 25000, 15000 };
        if (now - g_dn_last > 180000) g_dn_count = 0;
        g_dn_total = bleed[g_dn_count < 2 ? g_dn_count : 2]; g_dn_count++;
        g_dn_state = 1; g_dn_want = 0; g_dn_at = now; g_dn_done = 0; g_dn_help_t = 0; fall_t = 0; tell_t = 0; g_dn_both_t = 0; g_dn_carried_t = 0;
        dn_drop("we are down too"); dn_heal_end("we are down too", 1);
        fall_id = ms_id_of(g_dn_clips[0]);
        dn_map(1);
        logf_("downed: we are down (time %u), %lu s to be lifted", g_dn_count, g_dn_total / 1000);
        dn_send();
    }
    if (g_dn_state == 1) {
        if (!g_dn_die && dn_victim(now, me)) fall_t = now | 1;
        else if (!g_dn_die && (!fall_t || (ent_ms_now(me) != fall_id && (int)(now - fall_t) > 300))) {
            if (fall_t) logf_("downed: our body was %x, lying down again", ent_ms_now(me));
            ent_ms_id(me, fall_id, fall_t ? 3.0f : 0.0f);
            fall_t = now | 1;
        }
        if (g_dn_carried_t) {        /* dragged: before the partner's feet; the count waits */
            static DWORD ct;
            float fx = *(float *)(me + 0x40), fy = *(float *)(me + 0x44), n = sqrtf(fx * fx + fy * fy), d[3];      /* our own front: he is before us whichever way we look */
            int i, over = (int)(now - g_dn_carried_t) > 500;
            if (now - ct < 200) g_dn_at += now - ct;
            ct = now;
            if (over) { logf_("downed: put down by the partner"); notice_w(L"Напарник вас опустил"); g_dn_carried_t = 0; }
            if (n > 0.1f) {      /* behind his shoulder; from the avatar as we see it, not the newer network place */
                BYTE *av = ent_of(g_av_id);
                const float *o = av ? (const float *)(av + 0x60) : g_remote.pos;
                float rx = g_dn_cpos[0], ahead = g_dn_cpos[1], up = g_dn_cpos[2];
                if (over) { fx = -g_remote.dir[1]; fy = g_remote.dir[0]; n = 1.0f; rx = -0.4f; ahead = 0.4f; up = 0.05f; }      /* laid down at his feet */
                d[0] = o[0] + fx / n * ahead + fy / n * rx; d[1] = o[1] + fy / n * ahead - fx / n * rx; d[2] = o[2] + up;
                for (i = 0; i < 3; i++) d[i] = *(float *)(me + 0x60 + 4 * i) + (d[i] - *(float *)(me + 0x60 + 4 * i)) * (over ? 1.0f : g_dn_peer.carry == 1 ? 0.15f : 0.7f);
                dn_move(d[0], d[1], d[2]);
            }
        }
        if (!dn_partner()) { logf_("downed: the partner is gone, up again"); dn_get_up(now, 0.25f); }
        else if (dn_peer_state() == 1 || dn_peer_state() == 3) {
            /* both are down: the timers stop; the host dies for both after 2.5 s */
            g_dn_at = now - (g_dn_total - 5000);
            if (!g_dn_both_t) { g_dn_both_t = now | 1; logf_("downed: both are down"); notice_w(L"Оба ранены: загрузка последнего сохранения"); }
            else if (g_npc_role == 1 && !g_dn_die && (int)(now - g_dn_both_t) > 2500) {
                logf_("downed: both down, the host's player dies");
                lua_eval("BlockBuddyRescue() __out = 'ok'", out, sizeof out);
                g_dn_die = g_dn_blocked = 1;
                dn_map(0);
                dn_sethp(0.0f);
            }
        } else if (g_dn_done >= DN_HOLD) { logf_("downed: healed by the partner after %lu s", (now - g_dn_at) / 1000); notice_w(L"Напарник вас вылечил"); dn_get_up(now, 0.4f); }
        else if (now - g_dn_at >= g_dn_total && !(g_dn_help_t && (int)(now - g_dn_help_t) < 400)) {
            dn_dead(now, me);
        } else if (now - tell_t > 5000 && !(g_dn_help_t && (int)(now - g_dn_help_t) < 1500)) {
            wchar_t t[120];
            tell_t = now;
            _snwprintf(t, 119, L"Вы ранены. Ждите напарника: %lu с", (g_dn_total - (now - g_dn_at) + 500) / 1000); t[119] = 0;
            notice_w(t);
        }
    }
    if (g_dn_state == 3 && !g_dn_die) {
        if (!dn_partner()) {
            int i = dn_house(g_remote.pos, 0);
            logf_("downed: the partner is gone, up again at a safe house");
            if (i >= 0) dn_back(i, now); else dn_get_up(now, 1.0f);
        } else if (dn_peer_state() == 1 && g_npc_role == 1) {
            if (!g_dn_both_t) { g_dn_both_t = now | 1; logf_("downed: both are down"); notice_w(L"Напарник тоже ранен: загрузка последнего сохранения"); }
            else if ((int)(now - g_dn_both_t) > 2500) {
                logf_("downed: both down, the host's player dies");
                lua_eval("BlockBuddyRescue() __out = 'ok'", out, sizeof out);
                dn_eyes_off();
                dn_move(g_remote.pos[0], g_remote.pos[1], g_remote.pos[2] + 0.1f);
                g_dn_die = g_dn_blocked = 1;
                dn_map(0);
                dn_sethp(0.0f);
            }
        } else g_dn_both_t = 0;
        if (g_dn_state == 3 && !g_dn_die) {
            if (ent_ms_now(me) != ms_id_of(g_dn_clips[0]) && now - fall_t > 300) { fall_t = now; ent_ms_id(me, ms_id_of(g_dn_clips[0]), 3.0f); }
            dn_eyes(now);
        }
    }
    if (g_dn_state == 2) {
        if (g_dn_cam && !g_dn_house && (int)(now - g_dn_up_at) > 1000) dn_eyes_off();
        if (g_dn_house && (int)(now - g_dn_up_at) > 1000) {
            /* only now: the collapse holds the camera, moved earlier it stayed where we fell. The game's own teleport of the
             * mission scripts; if it does not take us there, our body is moved by hand */
            float dx = *(float *)(me + 0x60) - g_dn_pin[0], dy = *(float *)(me + 0x64) - g_dn_pin[1];
            int there = dx * dx + dy * dy < 100.0f;
            static int close;
            if (!g_dn_pin_t) close = dx * dx + dy * dy < 150.0f * 150.0f;
            if (close) {             /* the partner stands at the house and we with him: the area is there, the game's teleport would load for 10 s */
                if (!g_dn_pin_t) { g_dn_pin_t = now | 1; notice_w(L"Напарник вернул вас"); }
                if ((int)(now - g_dn_pin_t) < 400) dn_move(g_dn_pin[0], g_dn_pin[1], g_dn_pin[2]);
                else { logf_("downed: at the safe house: %s, moved by hand", there ? "yes" : "NO"); g_dn_house = 0; g_dn_pin_t = 0; dn_eyes_off(); }
            } else if (!g_dn_pin_t) {
                char code[160];
                g_dn_pin_t = now | 1;
                snprintf(code, sizeof code, "TeleportEntity(tostring(GetLocalPlayerId()), '%llu') __out = 'ok'", g_shouse[g_dn_house - 1].spawn);
                lua_eval(code, out, sizeof out);
                logf_("downed: teleport to the safe house: %s", out);
                notice_w(L"Напарник вернул вас");
            } else if ((int)(now - g_dn_pin_t) > 1500) {
                if (!there && now - g_dn_pin_t < 5000) { static DWORD lg; if (now - lg > 6000) { lg = now; logf_("downed: still %.0f m away, moved by hand", sqrtf(dx * dx + dy * dy)); } dn_move(g_dn_pin[0], g_dn_pin[1], g_dn_pin[2]); }
                else if (there || now - g_dn_pin_t > 5000) { logf_("downed: at the safe house: %s", there ? "yes" : "NO"); g_dn_house = 0; g_dn_pin_t = 0; dn_eyes_off(); }
            }
        }
        if ((int)(now - g_dn_up_at) > 1000 && !g_dn_house) {
            g_dn_state = 0; g_dn_last = now;
            logf_("downed: on our feet again after %lu ms", now - g_dn_up_at);
            dn_send();
        }
    }
    /* the partner's side: what to press, when close enough */
    dn_avatar(now);
    dn_box(now, me);
    {   /* After a scene the inventory has the weapon in the hands, but its model stays at the belt: the forced clips swallowed
         * the draw. drawweapon_now plays the drawing state of the avatar's weapon graph, which moves the model to the hand */
        static DWORD pend;
        if (dn_busy(now)) pend = now | 1;
        else if (pend && g_rx_weap[0] && !strcmp(g_rx_weap, g_av_weap) && (int)(now - pend) > 400) {
            BYTE *pw = strncmp(g_rx_weap, "weapons.Mounted", 15) && strncmp(g_rx_weap, "gadgets.", 8) ? pawn_comp_of(g_av_id) : NULL;
            pend = 0;
            if (pw) { pawn_state_event(pw, 0x2A47E3A3u); logf_("downed: the avatar draws its weapon again"); }
        }
    }
    if (!g_dn_state) {
        float d = dn_peer_dist();
        static int gkey, ekey;
        static DWORD step_t;
        static float lx, ly;
        int g = key_down(0x22, 'G'), e = key_down(0x12, 'E'), gp = g && !gkey, ep = e && !ekey, ps = dn_peer_state();
        gkey = g; ekey = e;
        dn_heal_tick(now, me, ps);
        dn_box_use(now, me, ep);
        if (g_dn_carry) {
            static DWORD mt;
            static float mx, my;
            float x = *(float *)(me + 0x60), y = *(float *)(me + 0x64), dx = x - mx, dy = y - my, l = sqrtf(dx * dx + dy * dy), dt = (now - mt) / 1000.0f;
            /* a man on the shoulder is heavy: no faster than the carrying clip walks, and on the spot while lifting or lowering */
            if (g_dn_cspeed > 0 && dt > 0 && dt < 0.2f) {
                float m = (g_dn_carry == 1 || g_dn_carry == 4 ? 0.0f : g_dn_cspeed) * dt;
                if (l > m && l < 1.0f) { x = mx + dx * m / l; y = my + dy * m / l; dn_move(x, y, *(float *)(me + 0x68)); }
            }
            if (dt > 0) { mt = now; mx = x; my = y; }
            if (ps != 1) dn_drop("no longer down");
            else if (!dn_partner()) dn_drop("the partner is gone");
            else if (g_dn_carry == 4) { if (now - step_t > 300 && (now - step_t > 2600 || ent_ms_now(ent_of(g_av_id)) != ms_id_of(DN_K_DROP))) { dn_drop("G"); near_t = now - 3000; } }
            else if (gp && g_dn_carry > 1) { dn_carry_clip(me, 4); dn_send(); step_t = now; }
            else if (now - step_t > (g_dn_carry == 1 ? 1600u : 350u)) {
                float v = sqrtf((x - lx) * (x - lx) + (y - ly) * (y - ly)) * 1000.0f / (now - step_t);
                int want = v > 0.4f ? 3 : 2;
                if (want != g_dn_carry) { dn_carry_clip(me, want); dn_send(); }
                step_t = now; lx = x; ly = y;
            }
        } else if (ps == 1 && !g_dn_heal && d < 3.2f && (gp || ep)) {
            if (gp) {
                logf_("downed: we carry the other player");
                dn_map(3);
                pair_link(3); dn_carry_clip(me, 1); dn_tie(1);
                step_t = now; lx = *(float *)(me + 0x60); ly = *(float *)(me + 0x64);
                notice_w(L"Вы несёте напарника. G - опустить");
            } else {
                int *sy = dn_syringes();
                g_dn_heal_syr = sy && *sy > 0; g_dn_heal = 1;
                logf_("downed: we heal the other player (%s)", g_dn_heal_syr ? "syringe" : "no syringe");
                if (!g_dn_heal_syr) notice_w(L"Шприцев нет, перевязка дольше");
                g_av_dockp[0] = g_av_dockp[1] = g_av_dockp[2] = g_av_dockp[3] = 0; g_av_dock = 2;      /* the paired clip alone places him, as in the game */
                pair_link(3);
                dn_signal(0x9D0F1AEFu);      /* BuddyDown_CradleEntry */
            }
            dn_send();
        } else if (ps == 1 && !g_dn_heal && d < 3.2f && now - near_t > 4000) { near_t = now; notice_w(L"E - вылечить, G - нести"); }
        g_dn_healing = g_dn_heal ? 1 : 0;
    }
    {
        static DWORD sent;
        if (now - sent >= (g_dn_state || dn_peer_state() ? 100u : 1000u)) { sent = now; dn_send(); }
    }
}
static void dn_set(int on) { g_downed = on; logf_("downed: %s", on ? "on" : "off"); }
/* downed test: one bullet hit of the given amount on our own player */
static void dn_hurtme(int amount)
{
    HitPkt k;
    void *h = NULL;
    BYTE *me = entity_obj(g_net_id, &h);
    if (h) (*(int *)((BYTE *)h + 8))--;
    if (!me || !g_st_orig[1]) { logf_("hurtme: no player"); return; }
    memset(&k, 0, sizeof k);
    k.type = 3; k.amount = amount; k.flags = 1; k.part = 0xAB3FB98Au; k.subvt = 0xE119A4; memcpy(k.pos, me + 0x60, 12); k.pos[2] += 1.2f;
    {
        static const unsigned tail[8] = { 0x72B28CED, 8, 0x3F18F79E, 0xBF4C83CA, 0xBD8D049B, 0x42340000, 8, 0xA2D12CBB };   /* of a real hit */
        memcpy(k.tail, tail, sizeof k.tail < sizeof tail ? sizeof k.tail : sizeof tail);
    }
    st_deliver(&k, me, g_st_orig[1], g_av_id);
}
static const char *g_pt_name[13] = { "av", "rld", "hp", "map", "notice", "world", "npchost", "hit", "dumpd", "npcjoin", "veh", "sig", "door" };
static double g_pt_cur[13], g_pt_max[13], g_pt_sum[13], g_pt_qpf;
static unsigned g_pf_n, g_pf_50, g_pf_150;
static DWORD g_pf_last, g_pf_report, g_pf_worst;
#define PT(k, call) do { LARGE_INTEGER a_, b_; if (!g_perf) { call; break; } QueryPerformanceCounter(&a_); call; QueryPerformanceCounter(&b_); \
    g_pt_cur[k] += (double)(b_.QuadPart - a_.QuadPart) * 1000.0 / g_pt_qpf; } while (0)
static void perf_frame(DWORD now)
{
    int k;
    double tot = 0;
    char top[160];
    if (!g_perf) return;
    if (!g_pt_qpf) { LARGE_INTEGER f; QueryPerformanceFrequency(&f); g_pt_qpf = (double)f.QuadPart; g_pf_report = now; }
    for (k = 0; k < 13; k++) { tot += g_pt_cur[k]; g_pt_sum[k] += g_pt_cur[k]; if (g_pt_cur[k] > g_pt_max[k]) g_pt_max[k] = g_pt_cur[k]; }
    if (g_pf_last) {
        DWORD gap = now - g_pf_last;
        g_pf_n++;
        if (gap > 50) g_pf_50++;
        if (gap > 150) g_pf_150++;
        if (gap > g_pf_worst) g_pf_worst = gap;
        if (gap > 300) {
            int o = 0;
            for (k = 0; k < 13 && o < 140; k++) if (g_pt_cur[k] > 1.0) o += snprintf(top + o, sizeof top - o, " %s %.0f", g_pt_name[k], g_pt_cur[k]);
            top[o] = 0;
            logf_("perf: hitch %lu ms; probe in the frame before it %.1f ms%s", (unsigned long)gap, tot, o ? top : "");
        }
    }
    g_pf_last = now;
    for (k = 0; k < 13; k++) g_pt_cur[k] = 0;
    if (now - g_pf_report >= 10000 && g_pf_n) {
        int o = 0;
        for (k = 0; k < 13 && o < 140; k++) if (g_pt_max[k] > 2.0 || g_pt_sum[k] / g_pf_n > 0.3)
            o += snprintf(top + o, sizeof top - o, " %s %.1f/%.2f", g_pt_name[k], g_pt_max[k], g_pt_sum[k] / g_pf_n);
        top[o] = 0;
        logf_("perf: %u frames in %lu ms (%.0f fps), >50 ms %u, >150 ms %u, worst %lu ms; probe max/avg ms:%s", g_pf_n,
              (unsigned long)(now - g_pf_report), g_pf_n * 1000.0 / (now - g_pf_report), g_pf_50, g_pf_150, (unsigned long)g_pf_worst, o ? top : " all small");
        g_pf_fps_last = g_pf_n * 1000.0 / (now - g_pf_report); g_pf_worst_last = g_pf_worst;
        g_pf_n = g_pf_50 = g_pf_150 = 0; g_pf_worst = 0; g_pf_report = now;
        for (k = 0; k < 13; k++) g_pt_max[k] = g_pt_sum[k] = 0;
    }
}
static void net_tick(void)
{
    DWORD now;
    if (g_net_cfg == 0) {
        if (g_av_id) av_remove();
        if (g_ns != INVALID_SOCKET) { closesocket(g_ns); g_ns = INVALID_SOCKET; logf_("net socket closed (tx=%u rx=%u)", g_net_tx, g_net_rx); }
        /* a joiner (coop_flags npcjoin) pauses its NPCs from the moment the world exists, before the session runs */
        if (g_npc_role == 2 && g_nstates && GetCurrentThreadId() == g_states[0].thread) npc_join_tick(GetTickCount());
        return;
    }
    if (g_nstates == 0 || GetCurrentThreadId() != g_states[0].thread) return;
    now = GetTickCount();
    if (g_net_cfg == 1) {
        WSADATA wd;
        struct sockaddr_in a;
        u_long nb = 1;
        WSAStartup(MAKEWORD(2, 2), &wd);
        memset(&g_peer, 0, sizeof g_peer);
        g_peer.sin_family = AF_INET; g_peer.sin_addr.s_addr = inet_addr(g_net_pip); g_peer.sin_port = htons((unsigned short)g_net_pport);
        if (g_peer.sin_addr.s_addr == INADDR_NONE) { logf_("net: bad peer address %s", g_net_pip); g_net_cfg = 0; return; }
        memset(&a, 0, sizeof a);
        /* a peer on this PC (127.x) keeps the port on loopback; any other peer needs the port on the network */
        a.sin_family = AF_INET; a.sin_port = htons((unsigned short)g_net_lport);
        a.sin_addr.s_addr = (ntohl(g_peer.sin_addr.s_addr) >> 24) == 127 ? htonl(INADDR_LOOPBACK) : htonl(INADDR_ANY);
        g_ns = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        if (bind(g_ns, (struct sockaddr *)&a, sizeof a) != 0) { logf_("net: bind %u failed (%d)", g_net_lport, WSAGetLastError()); closesocket(g_ns); g_ns = INVALID_SOCKET; g_net_cfg = 0; return; }
        ioctlsocket(g_ns, FIONBIO, &nb);
        g_net_seq = g_net_tx = g_net_rx = g_net_drop = 0; g_net_lastsend = g_net_lastlog = now; g_net_lastrx = 0;
        memset(&g_remote, 0, sizeof g_remote); g_rx_ext.valid = 0;
        g_net_cfg = 2;
        logf_("net: socket up, local %s:%u -> peer %s:%u", a.sin_addr.s_addr == htonl(INADDR_LOOPBACK) ? "127.0.0.1" : "0.0.0.0", g_net_lport, g_net_pip, g_net_pport);
    }
    if (g_walk && g_bodymat && !IsBadWritePtr(g_bodymat, 0x40)) {
        float t = (GetTickCount() - g_walk_t0) / 1000.0f;
        if (t > g_walk_secs) { g_walk = 0; logf_("walk finished"); }
        else {
            float ang = g_walk_speed * t / g_walk_r;
            *(float *)(g_bodymat + 0x30) = g_walk_c[0] + g_walk_r * (cosf(ang) - 1.0f);
            *(float *)(g_bodymat + 0x34) = g_walk_c[1] + g_walk_r * sinf(ang);
            *(float *)(g_bodymat + 0x38) = g_walk_c[2];
        }
    }
    /* make sure we know our own body */
    if (g_bodymat) {
        /* the cached body dies with the player (death, rescue, respawn) and its memory is freed: the 1 s status line read
         * its matrix and crashed the host. Drop it when it no longer looks like our body, or is away from our entity. */
        void *hd = NULL;
        BYTE *me = g_net_id ? entity_obj(g_net_id, &hd) : NULL;
        int bad = IsBadReadPtr(g_body, 4) || *(unsigned *)g_body != (unsigned)(g_base + RVA_BODY_VTABLE) || IsBadReadPtr(g_bodymat, 0x40);
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (!bad && me) {
            float dx = *(float *)(g_bodymat + 0x30) - *(float *)(me + 0x60), dy = *(float *)(g_bodymat + 0x34) - *(float *)(me + 0x64);
            if (dx * dx + dy * dy > 25.0f) bad = 1;
        }
        if (bad) { logf_("our cached body is gone (death, rescue or respawn): looking for it again"); g_body = NULL; g_bodymat = NULL; g_findtries = 0; }
    }
    if (!g_bodymat || IsBadReadPtr(g_body, 4) || *(unsigned *)g_body != (unsigned)(g_base + RVA_BODY_VTABLE)) {
        /* the body search scans all memory (a visible hitch): retry every 3 s at first, then back off to 60 s */
        if (now - g_net_lastfind > (g_findtries < 5 ? 3000u : 60000u)) {
            char c[64];
            g_net_lastfind = now; g_findtries++;
            snprintf(c, sizeof c, "findbody %llu", g_net_id);
            native_cmd(c);
        }
    }
    /* receive everything pending; only packets from the peer's address count (the port may differ behind NAT) */
    for (;;) {
        NetPktX4 q4;
        NetPktX3 q;
        NetPktX2 p;
        struct sockaddr_in from;
        int fl = sizeof from;
        static NpcPkt rb;
        int r = recvfrom(g_ns, (char *)&rb, sizeof rb, 0, (struct sockaddr *)&from, &fl);
        if (r == SOCKET_ERROR) { if (WSAGetLastError() == WSAEMSGSIZE) { g_net_drop++; continue; } break; }
        if (r == (int)sizeof(NpcArcPkt) && (rb.magic == NREQ_MAGIC || rb.magic == NARC_MAGIC)) {
            if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) { if (rb.magic == NREQ_MAGIC) npc_req_rx((const NpcArcPkt *)&rb); else npc_arc_rx((const NpcArcPkt *)&rb); }
            continue;
        }
        if (r == (int)sizeof(NpcWeapPkt) && rb.magic == NWPN_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) npc_weap_rx((const NpcWeapPkt *)&rb); continue; }
        if (r == (int)sizeof(NpcDepPkt) && rb.magic == NDP_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) ndp_rx((const NpcDepPkt *)&rb); continue; }
        if (r == (int)sizeof(NpcMsPkt) && rb.magic == NMS_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) nms_rx((const NpcMsPkt *)&rb); continue; }
        if (r == (int)sizeof(NpcAnimPkt) && rb.magic == NANM_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) npc_anim_rx((const NpcAnimPkt *)&rb); continue; }
        if (r == (int)sizeof(NpcHitPkt) && rb.magic == NSHT_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) npc_shot_apply((const NpcHitPkt *)&rb); continue; }
        if (r == 16 && rb.magic == 0x314D4C41u && g_npc_role == 2) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr && g_almsync) { g_alm_host = 1; g_alm_zone_rx = *(unsigned long long *)((BYTE *)&rb + 8); alm_set(*(unsigned long long *)((BYTE *)&rb + 8)); } continue; }
        if (r == 16 && rb.magic == 0x314D4C41u) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr && g_npc_role == 1 && g_almsync) { if (!g_alm_pending) logf_("almsync: the joiner's town is alarmed"); g_alm_pending = GetTickCount() | 1; alm_set(*(unsigned long long *)((BYTE *)&rb + 8)); } continue; }
        if (r == (int)sizeof(NpcHitPkt) && rb.magic == NHIT_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) npc_hit_apply((const NpcHitPkt *)&rb); continue; }
        if (r == (int)sizeof(BrkPkt) && rb.magic == BRK_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) brk_rx((const BrkPkt *)&rb); continue; }
        if (r == (int)sizeof(DwnPkt) && rb.magic == DWN_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) dn_rx((const DwnPkt *)&rb); continue; }
        if (r == (int)sizeof(SknPkt) && rb.magic == SKN_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) skin_rx((const SknPkt *)&rb); continue; }
        if (r > 4 && r < 68 && rb.magic == NAM_MAGIC) {
            /* only while the peer's game is really there: after it left, its relay keeps sending the name for ~20 s and
             * every one of them showed "подключается" / "отключился" again */
            if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr && !g_peer_bye && g_net_rx && GetTickCount() - g_net_lastrx < 2000) {
                char nm[64];
                memcpy(nm, (char *)&rb + 4, r - 4);
                nm[r - 4] = 0;
                if (!g_peer_named || strcmp(nm, g_peer_nick)) {
                    strcpy(g_peer_nick, nm);
                    if (!g_peer_named) notice_player(g_peer_nick, L"подключается");
                    g_peer_named = 1;
                    logf_("notice: the other player is %s", g_peer_nick);
                }
            }
            continue;
        }
        if (r == 16 && rb.magic == BYE_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) { if (!g_peer_bye) logf_("bye: the peer is leaving"); g_peer_bye = 1; g_bye_at = GetTickCount(); } continue; }
        if (r == (int)sizeof(RldPkt) && rb.magic == RLD_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) rld_rx((const RldPkt *)&rb); continue; }
        if (r == (int)sizeof(HitPkt) && rb.magic == HIT_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) hit_apply((const HitPkt *)&rb); continue; }
        if (r >= (int)offsetof(VehPkt, e) && rb.magic == VEH_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) veh_rx((const VehPkt *)&rb, r); continue; }
        if (r == (int)sizeof(NpcSigPkt) && rb.magic == NSG_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) nsg_rx((const NpcSigPkt *)&rb); continue; }
        if (r == (int)sizeof(NpcReactPkt) && rb.magic == NRE_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) nre_rx((const NpcReactPkt *)&rb); continue; }
        if (r >= (int)offsetof(MisPkt, e) && rb.magic == MIS_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) mis_rx((const MisPkt *)&rb, r); continue; }
        if (r == (int)sizeof(MakPkt) && rb.magic == MAK_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) mak_rx((const MakPkt *)&rb); continue; }
        if (r == (int)sizeof(DoorPkt) && rb.magic == DOR_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) door_rx((const DoorPkt *)&rb); continue; }
        if (r == (int)sizeof(SigPkt) && rb.magic == SIG_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) sig_rx((const SigPkt *)&rb); continue; }
        if (r >= 12 && rb.magic == NPC_MAGIC) { if (from.sin_addr.s_addr == g_peer.sin_addr.s_addr) npc_rx(&rb, r); continue; }
        if (r > (int)sizeof q4) { g_net_drop++; continue; }
        memcpy(&q4, &rb, r);
        q = q4.s;
        if (r == (int)sizeof q4) {
            if (q4.world_valid && from.sin_addr.s_addr == g_peer.sin_addr.s_addr) { g_rx_tod = q4.tod; g_rx_day = q4.day; g_rx_world = 1; }
            r = sizeof q;
        }
        p = q.w;
        if (r == (int)sizeof q) {
            g_rx_shot_seq = q.shot_seq; g_rx_shot_mode = q.shot_mode;
            memcpy(g_rx_shot_p, q.shot_p, sizeof g_rx_shot_p); memcpy(g_rx_shot_t, q.shot_t, sizeof g_rx_shot_t);
            r = sizeof p;
        }
        if ((r != (int)sizeof p.x.b && r != (int)sizeof p.x && r != (int)sizeof p) || p.x.b.magic != NET_MAGIC ||
            from.sin_addr.s_addr != g_peer.sin_addr.s_addr) { g_net_drop++; continue; }
        if (g_av_fake) continue;
        g_remote = p.x.b; g_net_rx++; g_net_lastrx = now;
        if (r >= (int)sizeof p.x) g_rx_ext = p.x; else g_rx_ext.valid = 0;
        if (r == (int)sizeof p) { p.weap[sizeof p.weap - 1] = 0; strcpy(g_rx_weap, p.weap); }
    }
    /* test stand-in for a peer: a point walking a circle (avfake), 20 updates per second like the real sender */
    if (g_av_fake && now - g_av_fake_last >= 50) {
        float t = (now - g_av_fake_t0) / 1000.0f, ang;
        g_av_fake_last = now;
        if (t > g_av_fake_secs) { g_av_fake = 0; logf_("avfake finished"); }
        else {
            ang = g_av_fake_speed * t / g_av_fake_r;
            g_remote.magic = NET_MAGIC; g_remote.seq++;
            g_remote.pos[0] = g_av_fake_c[0] + g_av_fake_r * cosf(ang);
            g_remote.pos[1] = g_av_fake_c[1] + g_av_fake_r * sinf(ang);
            g_remote.pos[2] = g_av_fake_c[2];
            g_remote.dir[0] = -sinf(ang); g_remote.dir[1] = cosf(ang);
            g_net_rx++; g_net_lastrx = now;
        }
    }
    if (g_npc_role == 2 && g_join_tp < 4 && g_net_rx > 10 && now - g_net_lastrx < 200 && g_remote.pos[0] != 0.0f && player_ready(g_net_id) &&
        g_bodymat && !IsBadWritePtr(g_bodymat, 0x40) && *(unsigned *)g_body == (unsigned)(g_base + RVA_BODY_VTABLE)) {
        /* the joiner loads the host's save, so it starts where the host stood when it saved; put it 2 m beside the host
         * now (the physics body's matrix as "tpb" does, and the entity position as "setpos"). Right after loading the
         * player was pushed out 80 m away: the host's avatar had been spawned on the same spot. The move comes 1 s after
         * the first contact (the avatar spawns right after it, see av_tick), is checked 4 s later, and another side of
         * the host is tried up to 4 times. */
        static DWORD first, moved;
        static float tx, ty;
        float d2 = (*(float *)(g_bodymat + 0x30) - tx) * (*(float *)(g_bodymat + 0x30) - tx) + (*(float *)(g_bodymat + 0x34) - ty) * (*(float *)(g_bodymat + 0x34) - ty);
        if (!first) first = now;
        if (moved && now - moved > 4000 && d2 < 9.0f) {
            logf_("join: our player stayed next to the host (try %d)", g_join_tp);
            g_join_tp = 4;
        } else if (!moved && now - first > 1000 && (d2 = (*(float *)(g_bodymat + 0x30) - g_remote.pos[0]) * (*(float *)(g_bodymat + 0x30) - g_remote.pos[0]) +
                   (*(float *)(g_bodymat + 0x34) - g_remote.pos[1]) * (*(float *)(g_bodymat + 0x34) - g_remote.pos[1])) >= 4.0f && d2 <= 100.0f) {
            logf_("join: our player is already %.1f m from the host, no move needed", sqrtf(d2));
            g_join_tp = 4;
        } else if (now - first > 1000 && (!moved || now - moved > 4000)) {
            static const float ox[4] = { 2.0f, -2.0f, 0.0f, 0.0f }, oy[4] = { 0.0f, 0.0f, 2.0f, -2.0f };
            float x = g_remote.pos[0] + ox[g_join_tp], y = g_remote.pos[1] + oy[g_join_tp], z = g_remote.pos[2] + 0.3f;
            void *hd = NULL;
            BYTE *me = entity_obj(g_net_id, &hd);
            if (hd) (*(int *)((BYTE *)hd + 8))--;
            logf_("join: moving our player from (%.1f %.1f %.1f) next to the host (%.1f %.1f %.1f), try %d", *(float *)(g_bodymat + 0x30),
                  *(float *)(g_bodymat + 0x34), *(float *)(g_bodymat + 0x38), x, y, z, g_join_tp + 1);
            *(float *)(g_bodymat + 0x30) = x; *(float *)(g_bodymat + 0x34) = y; *(float *)(g_bodymat + 0x38) = z;
            if (me) { *(float *)(me + 0x60) = x; *(float *)(me + 0x64) = y; *(float *)(me + 0x68) = z; }
            tx = x; ty = y; moved = now; g_join_tp++;
        }
    }
    {
        /* our player gone from the world for 2 s (back in the main menu, or loading): tell the peer we left, as on
         * quitting - leaving for the menu showed no "отключился" on the other PC. Back in the world, the packets
         * start a new session there ("подключается"). */
        static DWORD gone_since;
        static int left;
        void *hd = NULL;
        BYTE *me = g_net_id ? entity_obj(g_net_id, &hd) : NULL;
        if (hd) (*(int *)((BYTE *)hd + 8))--;
        if (me) {
            gone_since = 0;
            if (left) { left = 0; logf_("bye: our player is back in the world"); }
        } else if (!gone_since) gone_since = now | 1;
        else if (!left && now - gone_since > 2000) {
            left = 1;
            logf_("bye: our player has been out of the world for 2 s (menu or loading)");
            bye_send();
        }
        /* the joiner plays in the host's world: when the host leaves (BYE1) or goes silent, it goes back to the main
         * menu, once per host session. It waits 3 s first: the host's own load sends a bye too and its RLD1 then
         * restarts us with that save instead, and "Игрок <name> отключился" stays readable; packets of a new session
         * cancel it. */
        if (g_npc_role == 2 && g_net_rx) {
            static DWORD kick_at;
            static int kick_stage, kicked;
            int gone = (g_peer_bye && (int)(g_net_lastrx - g_bye_at) < 2000) || now - g_net_lastrx > AV_SILENT_MS;
            if (!gone) {
                if (kick_stage) logf_("menu: the host is back - staying");
                kick_stage = kicked = 0;
            } else if (me && !kicked && !g_quitting) {
                if (!kick_stage) { kick_stage = 1; kick_at = (now + 3000) | 1; logf_("menu: the host %s", g_peer_bye ? "left" : "is silent"); }
                else if (kick_stage == 1 && (int)(now - kick_at) >= 0) {
                    kick_stage = 2; kick_at = (now + 3000) | 1;
                    notice_w(L"Хост отключился: выход в главное меню");
                } else if (kick_stage == 2 && (int)(now - kick_at) >= 0) {
                    kick_stage = 0; kicked = 1;
                    quit_to_menu("the host left");
                }
            }
        }
    }
    perf_frame(now);
    PT(0, av_tick(now));
    PT(1, rld_host_tick(now));
    PT(2, hp_tick(now));
    PT(3, map_tick(now));
    PT(4, notice_tick());
    PT(5, world_tick(now));
    PT(6, npc_host_tick(now));
    PT(7, hit_tick(now));
    PT(8, dumpd_tick(now));
    PT(9, npc_join_tick(now));
    PT(10, veh_tick(now));
    PT(11, sig_tick(now));
    skin_tick(now);
    voice_tick(now);
    dn_tick(now);
    PT(12, door_tick(now));
    mis_tick(now);
    ac_tick(now);
    br_tick(now);
    /* send at 20 Hz */
    if ((g_bodymat || g_net_id) && now - g_net_lastsend >= 50 && player_ready(g_net_id)) {
        NetPktX4 q4;
        NetPktX3 q;
        NetPktX2 p;
        void *holder = NULL;
        BYTE *obj = entity_obj(g_net_id, &holder);
        g_net_lastsend = now;
        memset(&p, 0, sizeof p);
        p.x.b.magic = NET_MAGIC; p.x.b.seq = ++g_net_seq;
        if (g_bodymat) memcpy(p.x.b.pos, g_bodymat + 0x30, sizeof p.x.b.pos);
        else if (obj) memcpy(p.x.b.pos, obj + 0x60, sizeof p.x.b.pos);
        p.x.b.dir[0] = obj ? *(float *)(obj + 0x30) : 0; p.x.b.dir[1] = obj ? *(float *)(obj + 0x34) : 0;
        if (obj) tx_encode(obj, &p.x, now);
        strcpy(p.weap, g_tx_weap);
        if (g_dn_state == 3 || g_dn_house) {     /* dead: our body lies where it fell, whatever our hidden player does */
            memcpy(p.x.b.pos, g_dn_corpse, sizeof p.x.b.pos); memcpy(p.x.b.dir, g_dn_cdir, sizeof p.x.b.dir);
            p.x.vel[0] = p.x.vel[1] = p.x.vel[2] = 0; p.weap[0] = 0;
        }
        {
            /* a shot with no bullet event since the last packet (e.g. into the ground close by - the game sends none):
             * aim the point along our view instead, 25 m from the muzzle; aim angles (radians) are pitch and yaw from our
             * own ThirdParty memento, forward = (-sin yaw, cos yaw) */
            static unsigned last_shots, last_bullets;
            if (g_lx_obj && g_lx_shots != last_shots && g_shot_seq == last_bullets && g_tx_mem) {
                float pitch = np_dq(g_tx_mem + 0xAC, 360), yaw = np_dq(g_tx_mem + 0xC0, 360), mz[3], d[3];
                int i;
                if (g_shot_t[0] == 0 && g_shot_t[1] == 0 && g_shot_t[2] == 0) g_shot_t[2] = 1.67f;
                for (i = 0; i < 3; i++) mz[i] = p.x.b.pos[i] + g_shot_t[i];
                d[0] = -sinf(yaw) * cosf(pitch); d[1] = cosf(yaw) * cosf(pitch); d[2] = sinf(pitch);
                for (i = 0; i < 3; i++) g_shot_p[i] = mz[i] + 25.0f * d[i];
                if (++g_lx_aimed <= 30) logf_("tx: shot %u without a bullet: point from aim (pitch %.2f yaw %.2f) -> (%.2f %.2f %.2f)", g_lx_shots,
                                              pitch, yaw, g_shot_p[0], g_shot_p[1], g_shot_p[2]);
            }
            last_shots = g_lx_shots; last_bullets = g_shot_seq;
        }
        q.w = p; q.shot_seq = g_lx_obj ? g_lx_shots : g_shot_seq; q.shot_mode = g_shot_mode;
        memcpy(q.shot_p, g_shot_p, sizeof q.shot_p); memcpy(q.shot_t, g_shot_t, sizeof q.shot_t);
        if (holder) (*(int *)((BYTE *)holder + 8))--;
        memset(&q4, 0, sizeof q4); q4.s = q;
        if (g_ws_role == 1) { BYTE *env = env_obj(); if (env) { q4.tod = *(float *)(env + 0x260); q4.day = *(int *)(env + 0x4EC); q4.world_valid = 1; } }
        sendto(g_ns, (char *)&q4, sizeof q4, 0, (struct sockaddr *)&g_peer, sizeof g_peer);
        g_net_tx++;
    }
    if (now - g_net_lastlog >= 1000) {
        g_net_lastlog = now;
        logf_("net: tx=%u rx=%u local=(%.2f %.2f %.2f) remote=(%.2f %.2f %.2f) seq=%u age=%lums drop=%u", g_net_tx, g_net_rx,
              g_bodymat ? *(float *)(g_bodymat + 0x30) : 0, g_bodymat ? *(float *)(g_bodymat + 0x34) : 0, g_bodymat ? *(float *)(g_bodymat + 0x38) : 0,
              g_remote.pos[0], g_remote.pos[1], g_remote.pos[2], g_remote.seq, g_net_lastrx ? (unsigned long)(now - g_net_lastrx) : 0UL, g_net_drop);
    }
}

/* coop_auto.txt next to the probe: native commands (separated by ';' or lines) run once, 3 s after the game opened a
 * save and as soon as GetLocalPlayerId gives an id; "$ME" is replaced by that id. A session then starts as soon as
 * each copy is in its world (worldsync, avatar, netstart), with nobody typing commands. */
static int player_ready(unsigned long long me);
static void auto_start(void)
{
    static int done;
    char path[MAX_PATH], buf[1024], out[32], line[1100], *s, *e;
    FILE *f;
    size_t n;
    unsigned long long me;
    if (done || !g_sav_tick || GetTickCount() - g_sav_tick < 3000) return;
    strcpy(path, g_natpath); strcpy(strrchr(path, '\\') + 1, "coop_auto.txt");
    if (!(f = fopen(path, "rb"))) { done = 1; return; }
    n = fread(buf, 1, sizeof buf - 1, f); buf[n] = 0; fclose(f);
    lua_eval("__out = tostring(GetLocalPlayerId())", out, sizeof out);
    me = strtoull(out, NULL, 10);
    if (!me || me == ~0ULL) return;   /* not in the world yet: try again next poll */
    if (!player_ready(me)) return;
    done = 1;
    logf_("autostart: player %llu, running %s", me, path);
    for (s = buf; *s; s = e) {
        char *d = line, *q;
        for (e = s; *e && *e != ';' && *e != '\n' && *e != '\r'; e++) ;
        for (q = s; q < e && d < line + sizeof line - 24; q++) {
            if (q + 3 <= e && !strncmp(q, "$ME", 3)) { d += snprintf(d, line + sizeof line - d, "%llu", me); q += 2; }
            else *d++ = *q;
        }
        *d = 0;
        while (*e == ';' || *e == '\n' || *e == '\r') e++;
        if (line[0]) { logf_("autostart: %s", line); native_cmd(line); }
    }
}
static void pump_main(void)
{
    FILE *f;
    if (g_nstates == 0 || g_busy || GetCurrentThreadId() != g_states[0].thread) return;
    if (GetTickCount() - g_lastpoll < 250) return;
    g_lastpoll = GetTickCount();
    g_busy = 1; auto_start(); g_busy = 0;
    f = fopen(g_natpath, "rb");
    if (f) { fclose(f); g_busy = 1; run_native(); g_busy = 0; return; }
    f = fopen(g_cmdpath, "rb");
    if (!f) return;
    fclose(f);
    g_busy = 1;
    run_cmd(g_states[0].L);
    g_busy = 0;
}
static BOOL WINAPI h_PeekMessageA(LPMSG m, HWND h, UINT a, UINT b, UINT c) { if (!g_quitting) { hold_tick(); net_tick(); spin_tick(GetTickCount()); watchd_tick(); fire_latch_tick(); pump_main(); } return o_PeekMessageA(m, h, a, b, c); }
static BOOL WINAPI h_PeekMessageW(LPMSG m, HWND h, UINT a, UINT b, UINT c) { if (!g_quitting) { hold_tick(); net_tick(); spin_tick(GetTickCount()); watchd_tick(); fire_latch_tick(); pump_main(); } return o_PeekMessageW(m, h, a, b, c); }

static int __cdecl h_gettop(void *L)
{
    unsigned long tid = GetCurrentThreadId();
    int i, best = -1;
    for (i = 0; i < g_nstates; i++) if (g_states[i].L == L) break;
    if (i == g_nstates && g_nstates < MAXL) {
        g_states[i].L = L; g_states[i].thread = tid; g_states[i].hits = 0; g_nstates++;
        logf_("new lua_State %p first seen on thread %lu", L, tid);
    }
    if (i < MAXL) g_states[i].hits++;
    return o_gettop(L);
}

/* ---- "Cooperative" under Story Mode ----
 * Menus are code, not data (menus.fat holds only DLC map pictures, ui\*.mgb only layout). A list page builds its
 * rows as action objects passed to FUN_10cdbb80(page, UTF-16 label, char enabled, action) (thiscall, RET 0xC);
 * vf+0x40 FUN_10cdba50 clears the list (deletes each action through its vf 0 with 1); vf+0x10 is the page's update
 * (thiscall, float dt). The Story Mode page (vtable 0x10EBB120) gets its rows from FUN_108c9c50 (ECX = page: Continue
 * and Load Game when there are saves, New Story), called from its update once the save list is read.
 * We detour FUN_108c9c50: the page first shows "Singleplayer" (the game's own rows) and "Cooperative" (host or join,
 * then the same Continue / Load Game rows, with start-coop doing the Steam side). Labels are English: the English
 * menu font has no Cyrillic (Russian text showed as "?"). Our rows reuse the Quit action: 0x78 bytes from the game
 * allocator FUN_10228f30(size, 0) (cdecl), base ctor FUN_10188e20(page, 0) (thiscall), vtable 0x10EA23EC (8 slots);
 * its slot 5 (thiscall, one stack argument, called from the action's state machine FUN_101886f0) shows the Quit
 * box (FUN_10707760) and returns 1, our copy of the vtable has our function there and byte
 * +0x74 holds the row code. Sub-pages are the list cleared and built again from the update hook (never inside the
 * action, which the clear deletes). Once the page has not updated for a second (left), it starts at the top again.
 * Bridge to start-coop.ps1 -Role menu: we write bin\coop_menu.txt (host | join | pick <steamid> | cancel), it writes
 * bin\coop_menu_state.txt (UTF-8: line 1 the status, then "<steamid>\t<label>" per friend's game found, or "@play"
 * once a host is taken - Steam Join Game picks one without a row, so the friends page must follow the file; then also
 * "@world <host steamid> <host's character> <buddy> <buddy>", for the page where the joiner chooses a character). */
#define SM_VT    0xEBB120
#define SM_ROWS  0x8C9C50
#define MM_MAXH  4
enum { MM_TOP, MM_SP, MM_COOP, MM_FRIENDS, MM_PLAY, MM_LOOK, MM_LOOK2 };
#define MM_NMERC 12                      /* the first rows of g_mm_looks: the mercenaries; the rest are on the second page */
#define MM_LOOK0 40                      /* row codes: 39 = by chance, 40 + i = g_mm_looks[i] */
static const struct { const char *name; const wchar_t *label; } g_mm_looks[] = {
    { "Marty_Alencar", L"Marty Alencar" }, { "Josip_Idromeno", L"Josip Idromeno" }, { "Warren_Clyde", L"Warren Clyde" }, { "Paul_Ferenc", L"Paul Ferenc" },
    { "Quarbani_Singh", L"Quarbani Singh" }, { "Andre_Hyppolite", L"Andre Hyppolite" }, { "Hakim_Echebbi", L"Hakim Echebbi" }, { "Frank_Bilders", L"Frank Bilders" },
    { "Xianyong_Bai", L"Xianyong Bai" }, { "Flora_Guillen", L"Flora Guillen" }, { "Michele_Dachss", L"Michele Dachss" }, { "Nasreen_Davar", L"Nasreen Davar" },
    { "SoF_Generic", L"Special forces soldier" }, { "PoliceOfficer", L"Police officer" }, { "CabDriver", L"Cab driver" }, { "APR_Informant", L"APR informant" },
    { "XOD_Instructor", L"Instructor" }, { "Chief_Gendarme", L"Chief gendarme" }, { "Radio_DJ", L"Radio DJ" } };
#define MM_NLOOKS ((int)(sizeof g_mm_looks / sizeof *g_mm_looks))
static int g_mm_join, g_mm_asked;        /* joining a friend (not hosting); the character page was shown for this host */
static char g_mm_taken[3][32];           /* "@world": the host's character, then their buddies */
static void *g_mm_rows, *g_mm_update;    /* trampoline to FUN_108c9c50, the page's own update */
static void *g_mm_vt[8];                 /* Quit action vtable with our slot 5 */
static int g_mm_sub;
static volatile LONG g_mm_click = -1;
static int g_mm_state;                   /* start-coop wrote a state file (it runs in menu mode) */
static wchar_t g_mm_status[96];
static int g_mm_nh;
static int g_mm_play;                    /* the state file says "@play": a host is taken (Steam Join Game too) */
static char g_mm_hid[MM_MAXH][24];
static wchar_t g_mm_hl[MM_MAXH][96];
static FILETIME g_mm_stamp;
static DWORD g_mm_poll, g_mm_seen;
static char g_mm_dir[MAX_PATH];          /* bin\ with the trailing backslash */

/* slot 5 is thiscall with one stack argument (the Quit one ends RET 4); returns "done" in AL */
static int __attribute__((thiscall)) mm_act(BYTE *self, void *arg)
{
    (void)arg;
    InterlockedExchange(&g_mm_click, self[0x74]);
    return 1;
}
static void mm_add(void *page, const wchar_t *label, int code, int enabled)
{
    BYTE *a = ((void *(__cdecl *)(unsigned, int))(g_base + 0x228F30))(0x78, 0);
    if (!a) return;
    ((void *(__attribute__((thiscall)) *)(void *, void *, int))(g_base + 0x188E20))(a, page, 0);
    *(void ***)a = g_mm_vt;
    a[0x74] = (BYTE)code;
    ((int (__attribute__((thiscall)) *)(void *, const wchar_t *, char, void *))(g_base + 0xCDBB80))(page, label, (char)enabled, a);
}
static void mm_request(const char *text)
{
    char p[MAX_PATH], t[MAX_PATH];
    FILE *f;
    snprintf(t, sizeof t, "%scoop_menu.tmp", g_mm_dir);
    snprintf(p, sizeof p, "%scoop_menu.txt", g_mm_dir);
    if (!(f = fopen(t, "wb"))) { logf_("menu: cannot write %s", t); return; }
    fprintf(f, "%s\r\n", text);
    fclose(f);
    MoveFileExA(t, p, MOVEFILE_REPLACE_EXISTING);
    logf_("menu: request '%s' for start-coop", text);
}
/* re-reads coop_menu_state.txt when it changed (or force); 1 = something changed */
static int mm_poll(int force)
{
    char p[MAX_PATH], buf[4096], *ln, *nx, *tab;
    WIN32_FILE_ATTRIBUTE_DATA fa;
    FILETIME st = {0, 0};
    int have, n = 0;
    FILE *f;
    DWORD now = GetTickCount();
    if (!force && now - g_mm_poll < 1000) return 0;
    g_mm_poll = now;
    snprintf(p, sizeof p, "%scoop_menu_state.txt", g_mm_dir);
    have = GetFileAttributesExA(p, GetFileExInfoStandard, &fa);
    if (have) st = fa.ftLastWriteTime;
    if (!force && have == g_mm_state && CompareFileTime(&st, &g_mm_stamp) == 0) return 0;
    g_mm_state = have; g_mm_stamp = st;
    g_mm_status[0] = 0; g_mm_nh = 0; g_mm_play = 0;
    if (!have || !(f = fopen(p, "rb"))) return 1;
    n = (int)fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n > 0 ? n : 0] = 0;
    ln = buf;
    if (!strncmp(ln, "\xEF\xBB\xBF", 3)) ln += 3;
    for (n = 0; ln && *ln; ln = nx, n++) {
        if ((nx = strchr(ln, '\n'))) *nx++ = 0;
        if (*ln && ln[strlen(ln) - 1] == '\r') ln[strlen(ln) - 1] = 0;
        if (n == 0) { MultiByteToWideChar(CP_UTF8, 0, ln, -1, g_mm_status, 96); g_mm_status[95] = 0; continue; }
        if (!strcmp(ln, "@play")) { g_mm_play = 1; continue; }
        if (!strncmp(ln, "@world ", 7)) {
            char sid[24] = "";
            /* still the line of the game we just left, until start-coop writes the file again */
            if (g_mm_sub == MM_COOP || (g_mm_sub == MM_PLAY && !g_mm_join)) continue;
            memset(g_mm_taken, 0, sizeof g_mm_taken);
            sscanf(ln + 7, "%23s %31s %31s %31s", sid, g_mm_taken[0], g_mm_taken[1], g_mm_taken[2]);
            if (strcmp(sid, g_skin_world)) { strcpy(g_skin_world, sid); g_skin_read = 1; skin_file(0); }
            continue;
        }
        if (!(tab = strchr(ln, '\t')) || tab == ln || g_mm_nh >= MM_MAXH) continue;
        *tab = 0;
        lstrcpynA(g_mm_hid[g_mm_nh], ln, 24);
        if (!MultiByteToWideChar(CP_UTF8, 0, tab + 1, -1, g_mm_hl[g_mm_nh], 96)) lstrcpyW(g_mm_hl[g_mm_nh], L"?");
        g_mm_hl[g_mm_nh][95] = 0;
        g_mm_nh++;
    }
    return 1;
}
static int mm_taken(const char *name)
{
    int k;
    for (k = 0; k < 3; k++) if (!strcmp(name, g_mm_taken[k])) return 1;
    return 0;
}
static const wchar_t *mm_look_label(void)
{
    int k;
    for (k = 0; k < MM_NLOOKS; k++) if (!strcmp(g_skin, g_mm_looks[k].name)) return g_mm_looks[k].label;
    return L"by chance";
}
static void mm_look_rows(void *page, int from, int to)
{
    wchar_t t[64];
    for (; from < to; from++) {
        if (mm_taken(g_mm_looks[from].name)) continue;
        _snwprintf(t, 64, L"%ls%ls", g_mm_looks[from].label, !strcmp(g_skin, g_mm_looks[from].name) ? L" (now)" : L"");
        t[63] = 0;
        mm_add(page, t, MM_LOOK0 + from, 1);
    }
}
static void mm_world_left(void)
{
    g_mm_join = g_mm_asked = 0; g_skin_world[0] = 0; g_skin[0] = 0; g_skin_read = 0;
    memset(g_mm_taken, 0, sizeof g_mm_taken);
}
static void __attribute__((thiscall)) mm_rows(void *page)
{
    int k;
    mm_poll(1);
    switch (g_mm_sub) {
    case MM_TOP:
        mm_add(page, L"Singleplayer", 7, 1);
        mm_add(page, L"Cooperative", 1, 1);
        break;
    case MM_SP:
        ((void (__attribute__((thiscall)) *)(void *))g_mm_rows)(page);
        mm_add(page, L"Back", 4, 1);
        break;
    case MM_COOP:
        if (!g_mm_state) mm_add(page, L"Needs start-coop -Role menu", 6, 0);
        mm_add(page, L"Host a game", 2, g_mm_state);
        mm_add(page, L"Join a friend's game", 3, g_mm_state);
        mm_add(page, L"Back", 4, 1);
        break;
    case MM_FRIENDS:
        for (k = 0; k < g_mm_nh; k++) mm_add(page, g_mm_hl[k], 10 + k, 1);
        mm_add(page, g_mm_status[0] ? g_mm_status : L"Looking for friends' games...", 6, 0);
        mm_add(page, L"Back", 4, 1);
        break;
    case MM_LOOK: {
        /* the page shows 12 rows and nothing tells that it scrolls: who is taken goes into the title instead of grey rows */
        wchar_t t[96] = L"Choose your character";
        int q = 0;
        for (k = 0; k < 3; k++) if (g_mm_taken[k][0]) {
            _snwprintf(t + wcslen(t), 95 - wcslen(t), L"%ls%.*hs", q ? L", " : (wcscpy(t, L"Taken: "), L""), (int)strcspn(g_mm_taken[k], "_"), g_mm_taken[k]);
            q++;
        }
        mm_add(page, t, 6, 0);
        if (q < 2) mm_add(page, L"Other people...", 9, 1);
        mm_look_rows(page, 0, MM_NMERC);
        if (q >= 2) mm_add(page, L"Other people...", 9, 1);
        break; }
    case MM_LOOK2:
        mm_add(page, L"Choose your character", 6, 0);
        mm_look_rows(page, MM_NMERC, MM_NLOOKS);
        mm_add(page, L"Any of these", MM_LOOK0 - 1, 1);
        mm_add(page, L"Mercenaries...", 8, 1);
        break;
    default:   /* MM_PLAY: the game's own rows to load the save, our status, a way out */
        if (g_mm_join && !g_mm_play) {       /* start-coop has not taken the host yet: nothing to load */
            mm_add(page, g_mm_status[0] ? g_mm_status : L"Joining the host...", 6, 0);
            mm_add(page, L"Stop co-op", 5, 1);
            break;
        }
        ((void (__attribute__((thiscall)) *)(void *))g_mm_rows)(page);
        if (g_mm_status[0]) mm_add(page, g_mm_status, 6, 0);
        if (g_mm_join && g_skin_world[0]) {
            wchar_t t[64];
            _snwprintf(t, 64, L"Your character: %ls", mm_look_label()); t[63] = 0;
            mm_add(page, t, 8, 1);
        }
        mm_add(page, L"Stop co-op", 5, 1);
    }
    if (g_mm_sub != MM_SP && (g_mm_sub != MM_PLAY || (g_mm_join && !g_mm_play))) *(int *)((BYTE *)page + 0x204) = -1;   /* the New Story row */
    /* the end of FUN_108c9c50: give the list the input focus (without it no row is highlighted, Enter does nothing) */
    ((void (__attribute__((thiscall)) *)(void *, int, void *))(g_base + 0xAA5180))(*(void **)((BYTE *)page + 0x14), 0, *(void **)((BYTE *)page + 8));
}
static void mm_rebuild(void *page)
{
    ((void (__attribute__((thiscall)) *)(void *))(g_base + 0xCDBA50))(page);
    mm_rows(page);
}
static void __attribute__((thiscall)) mm_update(void *page, void *dt)
{
    LONG c;
    char req[48];
    DWORD now = GetTickCount();
    if (now - g_mm_seen > 1000 && g_mm_sub != MM_TOP) { logf_("menu: Story Mode page entered again, top level"); g_mm_sub = MM_TOP; }
    g_mm_seen = now;
    ((void (__attribute__((thiscall)) *)(void *, void *))g_mm_update)(page, dt);
    if (g_quitting) return;
    /* the chosen row's action is still queued on the page (+0x54 list, +0x58 count) until its state machine is done:
     * clearing the list deletes it, so wait for an empty queue */
    if (*(int *)((BYTE *)page + 0x58)) return;
    c = InterlockedExchange(&g_mm_click, -1);
    if (c < 0) {
        if (mm_poll(0) && g_mm_sub >= MM_COOP) {
            /* Steam Join Game picks the host without a row: go to the load rows like a pick */
            if (g_mm_play && g_mm_sub == MM_FRIENDS) { logf_("menu: host taken by start-coop (Steam Join Game)"); g_mm_sub = MM_PLAY; }
            /* first time in this host's game, or our character is taken there: choose one */
            if (g_mm_join && g_mm_play && g_skin_world[0] && !g_mm_asked && g_mm_sub == MM_PLAY) {
                g_mm_asked = 1;
                if (!g_skin[0] || mm_taken(g_skin)) { logf_("menu: choose a character (now %s, taken %s %s %s)", g_skin[0] ? g_skin : "none", g_mm_taken[0], g_mm_taken[1], g_mm_taken[2]); g_mm_sub = MM_LOOK; mm_rebuild(page); return; }
            }
            if (g_mm_sub < MM_LOOK) mm_rebuild(page);   /* a new status must not move the cursor in the list */
        }
        return;
    }
    logf_("menu: row %ld chosen (page %d)", c, g_mm_sub);
    if (c == 7) g_mm_sub = MM_SP;
    else if (c == 1) g_mm_sub = MM_COOP;
    else if (c == 2) { mm_world_left(); mm_request("host"); g_mm_sub = MM_PLAY; }
    else if (c == 3) { mm_world_left(); g_mm_join = 1; mm_request("join"); g_mm_sub = MM_FRIENDS; }
    else if (c == 8) g_mm_sub = MM_LOOK;
    else if (c == 9) g_mm_sub = MM_LOOK2;
    else if (c >= MM_LOOK0 - 1 && c < MM_LOOK0 + MM_NLOOKS) {
        skin_set(c < MM_LOOK0 ? g_skin_strangers[GetTickCount() / 16 % (sizeof g_skin_strangers / sizeof *g_skin_strangers)] : g_mm_looks[c - MM_LOOK0].name);
        g_mm_sub = MM_PLAY;
    }
    else if (c == 4) { if (g_mm_sub == MM_FRIENDS) mm_request("cancel"); g_mm_sub = g_mm_sub == MM_FRIENDS ? MM_COOP : MM_TOP; }
    else if (c == 5) { mm_world_left(); mm_request("cancel"); g_mm_sub = MM_COOP; }
    else if (c >= 10 && c < 10 + g_mm_nh) { snprintf(req, sizeof req, "pick %s", g_mm_hid[c - 10]); mm_request(req); g_mm_play = 0; g_mm_sub = MM_PLAY; }
    else return;
    mm_rebuild(page);
}
static void menu_install(void)
{
    void **vt = (void **)(g_base + SM_VT);
    BYTE *rows = g_base + SM_ROWS;
    DWORD old;
    char *s;
    GetModuleFileNameA(g_self, g_mm_dir, MAX_PATH);
    if ((s = strrchr(g_mm_dir, '\\'))) s[1] = 0;
    /* SUB ESP,0x9C at FUN_108c9c50 (6 bytes, moved to the trampoline) */
    if (vt[4] != (void *)(g_base + 0x8C9FA0) || memcmp(rows, "\x81\xEC\x9C\x00\x00\x00", 6) ||
        *(void **)(g_base + 0xEA23EC + 5 * 4) != (void *)(g_base + 0x7F8EE0)) {
        logf_("menu: unexpected Story Mode page / Quit action code, no co-op rows");
        return;
    }
    memcpy(g_mm_vt, g_base + 0xEA23EC, sizeof g_mm_vt);
    g_mm_vt[5] = (void *)mm_act;
    if (!VirtualProtect(vt + 4, 4, PAGE_READWRITE, &old)) { logf_("menu: vtable not writable (%lu)", GetLastError()); return; }
    g_mm_update = vt[4]; vt[4] = (void *)mm_update;
    VirtualProtect(vt + 4, 4, old, &old);
    g_mm_rows = make_detour(rows, 6, (void *)mm_rows, 1);
    logf_("menu: Singleplayer / Cooperative rows hooked into Story Mode (bridge files in %s)", g_mm_dir);
}

static void mis_install(void);
static void install_lua(HMODULE m)
{
    char *s;
    g_base = (BYTE *)m;
    lua_settop_ = (void *)(g_base + RVA_SETTOP);
    lua_dobuffer_ = (void *)(g_base + RVA_DOBUFFER);
    lua_checklstr_ = (void *)(g_base + RVA_CHECKLSTR);
    lua_getglobal_ = (void *)(g_base + RVA_GETGLOBAL);
    GetModuleFileNameA(g_self, g_cmdpath, MAX_PATH);
    s = strrchr(g_cmdpath, '\\');
    strcpy(s + 1, "coop_cmd.lua");
    strcpy(g_natpath, g_cmdpath);
    strcpy(strrchr(g_natpath, '\\') + 1, "coop_native.txt");
    o_gettop = (void *)make_detour(g_base + RVA_GETTOP, 7, h_gettop, 1);
    make_detour(g_base + RVA_ALERT, 6, h_alert, 0);
    mis_install();
    logf_("lua hooks installed (gettop, _ALERT); command file %s", g_cmdpath);
    menu_install();
}

static DWORD WINAPI watcher(LPVOID p)
{
    int tries;
    (void)p;
    for (tries = 0; tries < 1200; tries++) {
        HMODULE m = GetModuleHandleA("Dunia.dll");
        if (m) {
            logf_("Dunia.dll at %p, patching IAT", (void *)m);
            logf_("patched %d IAT entries", patch_iat(m));
            install_lua(m);
            return 0;
        }
        Sleep(50);
    }
    logf_("Dunia.dll never appeared");
    return 0;
}

/* real dinput8 */
static FARPROC g_real;
/* vkey <DIK code, hex> [ms] (test copies only: needs the file coop_vkeys.txt next to the probe when the game starts): one key
 * press through the game's own DirectInput keyboard, also while its window is in the background. Only while a press is under
 * way do the two reads below return anything but the real keyboard's answer. */
static void *g_vk_dev;
static HRESULT (WINAPI *o_did_state)(void *, DWORD, void *), (WINAPI *o_did_data)(void *, DWORD, DWORD *, DWORD *, DWORD);
static HRESULT (WINAPI *o_di_create)(void *, const GUID *, void **, void *);
static volatile LONG g_vk_ns, g_vk_nd;   /* stage 1: press to report, 2: held, 3: release to report */
static DWORD g_vk_until;
static void vkey_cmd(int key, int ms)
{
    if (!g_vk_dev) { logf_("vkey: no keyboard (coop_vkeys.txt missing at start?)"); return; }
    logf_("vkey: %02x for %d ms (reads so far: state %ld, data %ld, last stage %ld)", key, ms, g_vk_ns, g_vk_nd, g_vk_stage);
    g_vk_key = key & 255; g_vk_until = GetTickCount() + ms; g_vk_stage = 1;
}
/* vmouse <dx> <dy>: one mouse move through the game's own DirectInput mouse, same rules as vkey */
static void *g_vm_dev;
static volatile LONG g_vm_x, g_vm_y, g_vm_n, g_vm_sz;
static HRESULT WINAPI h_did_state(void *dev, DWORD n, void *buf)
{
    HRESULT r = o_did_state(dev, n, buf);
    if (dev == g_vm_dev) { g_vm_n++; g_vm_sz = n; }
    if (dev == g_vm_dev && (n == 16 || n == 20) && (g_vm_x || g_vm_y)) {
        if (FAILED(r)) memset(buf, 0, n);
        ((LONG *)buf)[0] += InterlockedExchange(&g_vm_x, 0); ((LONG *)buf)[1] += InterlockedExchange(&g_vm_y, 0);
        return S_OK;
    }
    if (dev != g_vk_dev || n != 256) return r;
    g_vk_ns++;
    if (!g_vk_stage) return r;
    if (FAILED(r)) memset(buf, 0, n);
    if ((int)(GetTickCount() - g_vk_until) < 0) ((BYTE *)buf)[g_vk_key] = 0x80;
    else if (!g_vk_nd) g_vk_stage = 0;             /* this game reads states only */
    return S_OK;
}
static HRESULT WINAPI h_did_data(void *dev, DWORD sz, DWORD *od, DWORD *cnt, DWORD fl)
{
    LONG st;
    if (dev == g_vm_dev && od && cnt && *cnt && sz >= 16 && !(fl & 1) && (g_vm_x || g_vm_y)) {
        int y = !g_vm_x;
        memset(od, 0, sz);
        od[0] = y ? 4 : 0; od[1] = (DWORD)InterlockedExchange(y ? &g_vm_y : &g_vm_x, 0); od[2] = GetTickCount(); od[3] = od[2];
        *cnt = 1;
        return S_OK;
    }
    if (dev != g_vk_dev) return o_did_data(dev, sz, od, cnt, fl);
    g_vk_nd++;
    st = g_vk_stage;
    if (st == 2 && (int)(GetTickCount() - g_vk_until) >= 0) st = g_vk_stage = 3;
    if (!st) return o_did_data(dev, sz, od, cnt, fl);
    if (st == 2 || !od || !cnt || !*cnt || sz < 16) { if (cnt) *cnt = 0; return S_OK; }
    memset(od, 0, sz);
    od[0] = g_vk_key; od[1] = st == 1 ? 0x80 : 0; od[2] = GetTickCount(); od[3] = g_vk_nd;
    *cnt = 1;
    if (!(fl & 1)) g_vk_stage = st == 1 ? 2 : 0;   /* DIGDD_PEEK leaves it */
    return S_OK;
}
static void *vt_set(void *obj, int slot, void *fn)
{
    void **vt = *(void ***)obj, *o = vt[slot];
    DWORD old;
    if (o == fn || !VirtualProtect(vt + slot, 4, PAGE_EXECUTE_READWRITE, &old)) return NULL;
    vt[slot] = fn;
    VirtualProtect(vt + slot, 4, old, &old);
    return o;
}
static void vmouse_cmd(int x, int y) { logf_("vmouse: %d %d%s (state reads %ld of %ld bytes, move left %ld %ld)", x, y, g_vm_dev ? "" : " (no mouse)", g_vm_n, g_vm_sz, g_vm_x, g_vm_y); g_vm_x = x; g_vm_y = y; }
static HRESULT WINAPI h_di_create(void *di, const GUID *g, void **dev, void *outer)
{
    HRESULT r = o_di_create(di, g, dev, outer);
    void *o;
    if (SUCCEEDED(r) && g->Data1 == 0x6F1D2B61) {  /* GUID_SysKeyboard */
        if ((o = vt_set(*dev, 9, (void *)h_did_state))) o_did_state = o;
        if ((o = vt_set(*dev, 10, (void *)h_did_data))) o_did_data = o;
        if (o_did_state && o_did_data) g_vk_dev = *dev;
        logf_("vkey: keyboard %p", *dev);
    } else if (SUCCEEDED(r) && g->Data1 == 0x6F1D2B60) {   /* GUID_SysMouse; its class may share the keyboard's table */
        if ((o = vt_set(*dev, 9, (void *)h_did_state)) && !o_did_state) o_did_state = o;
        if ((o = vt_set(*dev, 10, (void *)h_did_data)) && !o_did_data) o_did_data = o;
        g_vm_dev = *dev;
        logf_("vkey: mouse %p", *dev);
    }
    return r;
}
HRESULT WINAPI DirectInput8Create(HINSTANCE a, DWORD b, REFIID c, LPVOID *d, LPUNKNOWN e)
{
    HRESULT r = g_real ? ((HRESULT (WINAPI *)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN))g_real)(a, b, c, d, e) : E_FAIL;
    char path[MAX_PATH];
    void *o;
    GetModuleFileNameA(g_self, path, MAX_PATH);
    strcpy(strrchr(path, '\\') + 1, "coop_vkeys.txt");
    if (SUCCEEDED(r) && GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES && (o = vt_set(*d, 3, (void *)h_di_create))) o_di_create = o;
    return r;
}

BOOL WINAPI DllMain(HINSTANCE inst, DWORD reason, LPVOID res)
{
    (void)res;
    if (reason == DLL_PROCESS_ATTACH) {
        char path[MAX_PATH], sys[MAX_PATH];
        HMODULE r;
        g_self = inst;
        SetUnhandledExceptionFilter(crash_filter);
        AddVectoredExceptionHandler(1, veh_filter);
        DisableThreadLibraryCalls(inst);
        InitializeCriticalSection(&g_cs);
        GetModuleFileNameA(inst, path, MAX_PATH);
        strcpy(strrchr(path, '\\') + 1, "coop_probe.log");
        g_log = fopen(path, "a");
        logf_("probe loaded, cmdline: %s", GetCommandLineA());
        GetSystemDirectoryA(sys, MAX_PATH);
        strcat(sys, "\\dinput8.dll");
        r = LoadLibraryA(sys);
        g_real = r ? GetProcAddress(r, "DirectInput8Create") : NULL;
        CreateThread(NULL, 0, watcher, NULL, 0, NULL);
    }
    return TRUE;
}
