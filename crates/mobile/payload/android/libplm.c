/*
 * libplm - clean-room Phoenix loader shim for Android.
 *
 * The Discord Phoenix host library imports only __android_log_write
 * from liblog.so, so its DT_NEEDED entry is rewritten to this
 * equal-length soname. libplm forwards log calls to the real system
 * liblog so host logging keeps working, then bootstraps the mod
 * payload when present.
 *
 * Built without bionic headers: the two libc functions used here are
 * declared directly. Link against arm64 libc.so/libdl.so so the
 * resulting library resolves inside the application namespace.
 */

typedef int (*log_write_fn)(int prio, const char *tag, const char *text);
typedef void (*payload_init_fn)(void);

extern void *dlopen(const char *filename, int flags);
extern void *dlsym(void *handle, const char *symbol);
extern int open(const char *path, int flags, ...);
extern long write(int fd, const void *buf, unsigned long count);
extern int close(int fd);

#define PHX_RTLD_NOW 2
#define PHX_O_WRONLY 1
#define PHX_O_CREAT 0x40
#define PHX_O_TRUNC 0x200
#define PHX_LOG_INFO 4

static log_write_fn sys_log_write;

__attribute__((visibility("default")))
int __android_log_write(int prio, const char *tag, const char *text) {
    if (sys_log_write != 0)
        return sys_log_write(prio, tag, text);
    return 0;
}

static void phx_log(const char *text) {
    if (sys_log_write != 0)
        sys_log_write(PHX_LOG_INFO, "Phoenix", text);
}

static void try_load_payload(const char *path) {
    void *handle = dlopen(path, PHX_RTLD_NOW);
    payload_init_fn init;
    if (handle == 0)
        return;
    init = (payload_init_fn)dlsym(handle, "phoenix_payload_init");
    if (init != 0) {
        init();
        phx_log("payload initialized");
    }
}

__attribute__((constructor)) static void phoenix_loader_init(void) {
    static const char marker_path[] =
        "/data/data/com.discord/cache/phoenix-libplm-loaded";
    static const char marker_msg[] = "phoenix libplm loaded\n";
    void *log;
    int fd;

    log = dlopen("/system/lib64/liblog.so", PHX_RTLD_NOW);
    if (log != 0)
        sys_log_write = (log_write_fn)dlsym(log, "__android_log_write");
    phx_log("libplm initialized");

    /* Payload shipped inside the APK resolves by soname; an updatable
       copy under the app files directory takes the second slot. */
    try_load_payload("libphoenix_payload.so");
    try_load_payload("/data/data/com.discord/files/phoenix/libphoenix_payload.so");

    fd = open(marker_path, PHX_O_WRONLY | PHX_O_CREAT | PHX_O_TRUNC, 0644);
    if (fd >= 0) {
        write(fd, marker_msg, sizeof(marker_msg) - 1);
        close(fd);
    }
}
