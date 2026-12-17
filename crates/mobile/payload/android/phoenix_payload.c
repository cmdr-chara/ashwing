/*
 * Minimal Phoenix Android payload example.
 *
 * libplm dlopens this library (soname libphoenix_payload.so, either
 * from the APK or from the app files directory) and calls
 * phoenix_payload_init. Real mod functionality replaces this stub.
 * Built the same way as libplm.c (see docs/mobile/android.md).
 */

extern int open(const char *path, int flags, ...);
extern long write(int fd, const void *buf, unsigned long count);
extern int close(int fd);

#define PHX_O_WRONLY 1
#define PHX_O_CREAT 0x40
#define PHX_O_TRUNC 0x200

__attribute__((visibility("default"))) void phoenix_payload_init(void) {
    static const char marker_path[] =
        "/data/data/com.discord/cache/phoenix-payload-loaded";
    static const char marker_msg[] = "phoenix payload initialized\n";
    int fd = open(marker_path, PHX_O_WRONLY | PHX_O_CREAT | PHX_O_TRUNC, 0644);
    if (fd >= 0) {
        write(fd, marker_msg, sizeof(marker_msg) - 1);
        close(fd);
    }
}
