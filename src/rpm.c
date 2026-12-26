/*
 * rpm.c - RPM 解析、RPM→DEB 转换、从打包目录构建 DEB
 *
 * 完全自包含，不依赖 rpm/rpm2cpio/cpio/ar/dpkg-deb 等外部命令：
 *  - RPM header（lead + signature + main）按二进制 tag 结构自行解析
 *  - payload（cpio + gzip/xz/zstd/lzma/bzip2 压缩流）由 libarchive 解包
 *  - 生成的 .deb 由 libarchive 写 tar.xz + 手写 ar 容器
 */
#define _GNU_SOURCE
#include "dpm.h"
#include <archive.h>
#include <archive_entry.h>
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ============================ 大端读取 ============================ */
static uint32_t rd32be(const unsigned char *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

/* ============================ RPM header 结构 ============================ */
typedef struct {
    uint32_t tag, type, offset, count;
} RpmEntry;

typedef struct {
    RpmEntry *entries;
    size_t count;
    unsigned char *store;
    size_t store_size;
    unsigned char *raw;   /* entries + store 的整块缓冲 */
} RpmHeader;

/* RPM header 数据类型 */
#define RPM_TYPE_NULL        0
#define RPM_TYPE_CHAR        1
#define RPM_TYPE_INT8        2
#define RPM_TYPE_INT16       3
#define RPM_TYPE_INT32       4
#define RPM_TYPE_INT64       5
#define RPM_TYPE_STRING      6
#define RPM_TYPE_BIN         7
#define RPM_TYPE_STRING_ARRAY 8
#define RPM_TYPE_I18NSTRING  9

/* 常用 tag */
#define RPMTAG_NAME          1000
#define RPMTAG_VERSION       1001
#define RPMTAG_RELEASE       1002
#define RPMTAG_EPOCH         1003
#define RPMTAG_SUMMARY       1004
#define RPMTAG_DESCRIPTION   1005
#define RPMTAG_SIZE          1009
#define RPMTAG_LICENSE       1014
#define RPMTAG_PACKAGER      1015
#define RPMTAG_GROUP         1016
#define RPMTAG_URL           1020
#define RPMTAG_OS            1021
#define RPMTAG_ARCH          1022
#define RPMTAG_PREIN         1023
#define RPMTAG_POSTIN        1024
#define RPMTAG_PREUN         1025
#define RPMTAG_POSTUN        1026
#define RPMTAG_FILEFLAGS     1035
#define RPMTAG_PROVIDENAME   1047
#define RPMTAG_REQUIREFLAGS  1048
#define RPMTAG_REQUIRENAME   1049
#define RPMTAG_REQUIREVERSION 1050
#define RPMTAG_CONFLICTNAME  1054
#define RPMTAG_OBSOLETENAME  1090
#define RPMTAG_PROVIDEFLAGS  1112
#define RPMTAG_PROVIDEVERSION 1113
#define RPMTAG_PAYLOADFORMAT 1124
#define RPMTAG_PAYLOADCOMPRESSOR 1125

/* 读取位于文件 off 处的一个 header；返回是否成功，*next_off 为下一个结构起始偏移 */
static bool read_rpm_header(FILE *f, long off, RpmHeader *h, long *next_off) {
    memset(h, 0, sizeof(*h));
    unsigned char prefix[16];
    if (fseek(f, off, SEEK_SET) != 0 || fread(prefix, 1, 16, f) != 16) return false;
    if (prefix[0] != 0x8e || prefix[1] != 0xad || prefix[2] != 0xe8) return false;
    uint32_t nindex = rd32be(prefix + 8);
    uint32_t hsize  = rd32be(prefix + 12);
    /* 防止恶意超大值导致 OOM */
    if (nindex > 200000 || hsize > 128 * 1024 * 1024) return false;
    size_t idx_bytes = (size_t)nindex * 16;
    size_t total = idx_bytes + hsize;
    unsigned char *raw = malloc(total ? total : 1);
    if (!raw) return false;
    if (fread(raw, 1, total, f) != total) { free(raw); return false; }
    h->raw = raw;
    h->entries = (RpmEntry *)raw;   /* x86_64/arm 均为小端，但 index 项本身是大端，
                                       逐字段用 rd32be 转换后写回结构体 */
    for (size_t i = 0; i < nindex; i++) {
        unsigned char *p = raw + i * 16;
        h->entries[i].tag = rd32be(p);
        h->entries[i].type = rd32be(p + 4);
        h->entries[i].offset = rd32be(p + 8);
        h->entries[i].count = rd32be(p + 12);
    }
    h->count = nindex;
    h->store = raw + idx_bytes;
    h->store_size = hsize;
    if (next_off) {
        /* 返回本 header 的精确结束位置；signature header 之后需由调用方补齐到 8 字节边界，
           main header 之后则直接就是 payload（不可再对齐） */
        *next_off = off + 16 + (long)total;
    }
    return true;
}

static void rpm_header_free(RpmHeader *h) {
    free(h->raw);
    memset(h, 0, sizeof(*h));
}

static const char *rpm_get_str(const RpmHeader *h, uint32_t tag) {
    for (size_t i = 0; i < h->count; i++) {
        if (h->entries[i].tag == tag &&
            (h->entries[i].type == RPM_TYPE_STRING || h->entries[i].type == RPM_TYPE_I18NSTRING) &&
            h->entries[i].count >= 1 && h->entries[i].offset < h->store_size) {
            const char *s = (const char *)(h->store + h->entries[i].offset);
            size_t max = h->store_size - h->entries[i].offset;
            if (memchr(s, '\0', max)) return s;
            return NULL;
        }
    }
    return NULL;
}

static uint32_t rpm_get_i32(const RpmHeader *h, uint32_t tag) {
    for (size_t i = 0; i < h->count; i++) {
        if (h->entries[i].tag == tag && h->entries[i].type == RPM_TYPE_INT32 &&
            h->entries[i].count >= 1 && h->entries[i].offset + 4 <= h->store_size) {
            return rd32be(h->store + h->entries[i].offset);
        }
    }
    return 0;
}

/* 返回字符串数组（调用方 free） */
static char **rpm_get_str_array(const RpmHeader *h, uint32_t tag, size_t *out_n) {
    *out_n = 0;
    for (size_t i = 0; i < h->count; i++) {
        if (h->entries[i].tag != tag || h->entries[i].type != RPM_TYPE_STRING_ARRAY) continue;
        uint32_t off = h->entries[i].offset, cnt = h->entries[i].count;
        if (cnt > 200000 || off >= h->store_size) return NULL;
        char **arr = calloc(cnt ? cnt : 1, sizeof(char *));
        if (!arr) return NULL;
        size_t p = off, n = 0;
        while (n < cnt && p < h->store_size) {
            const char *s = (const char *)(h->store + p);
            size_t max = h->store_size - p;
            const char *end = memchr(s, '\0', max);
            if (!end) break;
            arr[n++] = dpm_strdup(s);
            p += (size_t)(end - s) + 1;
        }
        *out_n = n;
        return arr;
    }
    return NULL;
}

static void free_str_array(char **arr, size_t n) {
    if (!arr) return;
    for (size_t i = 0; i < n; i++) free(arr[i]);
    free(arr);
}

/* ============================ 名称/版本/架构规范化 ============================ */

/* Debian 包名：[a-z0-9][a-z0-9+.-]+ */
static char *rpm_sanitize_pkg_name(const char *s) {
    if (!s) return NULL;
    char *out = dpm_strdup(s);
    for (char *p = out; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c >= 'A' && c <= 'Z') *p = (char)(c - 'A' + 'a');
        else if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.'))
            *p = '-';
    }
    /* 去掉首尾非法连字符/点 */
    while (*out == '-' || *out == '.') memmove(out, out + 1, strlen(out));
    size_t l = strlen(out);
    while (l && (out[l-1] == '-' || out[l-1] == '.')) out[--l] = '\0';
    return out;
}

/* Debian 版本：epoch:upstream[-revision]，仅允许 [0-9A-Za-z.+~:-] */
static char *rpm_sanitize_version(const char *ver, const char *rel, uint32_t epoch) {
    char *clean_v = dpm_strdup(ver ? ver : "0");
    char *clean_r = dpm_strdup(rel ? rel : "1");
    for (char *p = clean_v; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') || c == '.' || c == '+' || c == '~' || c == ':')) *p = '.';
    }
    for (char *p = clean_r; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
              (c >= 'A' && c <= 'Z') || c == '.' || c == '+' || c == '~')) *p = '.';
    }
    /* 去掉版本号首尾的点/连字符，避免 Debian 版本非法 */
    size_t l;
    while (*clean_v == '.' || *clean_v == '-') memmove(clean_v, clean_v + 1, strlen(clean_v));
    l = strlen(clean_v); while (l && (clean_v[l-1] == '.' || clean_v[l-1] == '-')) clean_v[--l] = '\0';
    while (*clean_r == '.') memmove(clean_r, clean_r + 1, strlen(clean_r));
    l = strlen(clean_r); while (l && clean_r[l-1] == '.') clean_r[--l] = '\0';
    char *res = NULL;
    if (epoch > 0) {
        size_t n = strlen(clean_v) + strlen(clean_r) + 32;
        res = malloc(n);
        snprintf(res, n, "%u:%s-%s", epoch, clean_v, clean_r);
    } else {
        size_t n = strlen(clean_v) + strlen(clean_r) + 8;
        res = malloc(n);
        snprintf(res, n, "%s-%s", clean_v, clean_r);
    }
    free(clean_v); free(clean_r);
    return res;
}

static const char *rpm_map_arch(const char *arch) {
    if (!arch) return NULL;
    if (!strcmp(arch, "noarch")) return "all";
    if (!strcmp(arch, "x86_64") || !strcmp(arch, "amd64")) return "amd64";
    if (!strcmp(arch, "aarch64") || !strcmp(arch, "arm64")) return "arm64";
    if (!strcmp(arch, "armv7hl") || !strcmp(arch, "armv7hnl") || !strcmp(arch, "armhf")) return "armhf";
    if (!strcmp(arch, "i386") || !strcmp(arch, "i486") || !strcmp(arch, "i586") || !strcmp(arch, "i686")) return "i386";
    if (!strcmp(arch, "ppc64le")) return "ppc64el";
    if (!strcmp(arch, "s390x")) return "s390x";
    if (!strcmp(arch, "riscv64")) return "riscv64";
    return NULL;
}

/* 过滤 RPM 特有伪依赖（/bin/sh、libc.so.6、rpmlib()、config() 等），
   只保留看起来像真实包名的依赖，并做常见 RPM→Debian 名称映射 */
static char *rpm_dep_to_debian(const char *dep) {
    if (!dep || !*dep) return NULL;
    if (strchr(dep, '/') || strchr(dep, '(') || strchr(dep, ')') ||
        strchr(dep, ' ') || strchr(dep, '\t') || strstr(dep, ".so")) return NULL;
    if (dpm_startswith(dep, "rpmlib") || dpm_startswith(dep, "config") ||
        dpm_startswith(dep, "pkgconfig")) return NULL;
    /* 仅允许包名字符 */
    for (const char *p = dep; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
              c == '+' || c == '-' || c == '.' || c == '_'))
            return NULL;
    }
    static const struct { const char *from, *to; } map[] = {
        {"glibc", "libc6"}, {"libstdc++", "libstdc++6"}, {"libgcc", "libgcc-s1"},
        {"zlib", "zlib1g"}, {"openssl-libs", "libssl3"}, {"openssl", "openssl"},
        {"ncurses-libs", "libncurses6"}, {"bash", "bash"}, {"coreutils", "coreutils"},
        {"sed", "sed"}, {"grep", "grep"}, {"gzip", "gzip"}, {"tar", "tar"},
        {"systemd", "systemd"}, {"dbus", "dbus"}, {"filesystem", "base-files"},
        {NULL, NULL}
    };
    for (int i = 0; map[i].from; i++) {
        if (dpm_streq(dep, map[i].from)) return dpm_strdup(map[i].to);
    }
    return rpm_sanitize_pkg_name(dep);
}

/* 把字符串数组过滤映射成去重的 Debian 依赖串（逗号分隔） */
static char *rpm_filter_deps(const RpmHeader *h, uint32_t tag) {
    size_t n = 0;
    char **arr = rpm_get_str_array(h, tag, &n);
    StrVec out; sv_init(&out);
    for (size_t i = 0; i < n; i++) {
        char *d = rpm_dep_to_debian(arr[i]);
        if (d && *d && !sv_contains(&out, d)) sv_push_owned(&out, d);
        else free(d);
    }
    free_str_array(arr, n);
    char *joined = sv_join(&out, ", ");
    sv_free(&out);
    return joined;
}

/* ============================ 通用：目录打包为 tar.xz ============================ */
static bool tar_add_tree(struct archive *a, const char *root, const char *rel, bool skip_debian_top) {
    char *dirpath = rel && *rel ? dpm_path_join(root, rel) : dpm_strdup(root);
    DIR *d = opendir(dirpath);
    if (!d) { free(dirpath); return false; }
    struct dirent *ent;
    bool ok = true;
    while ((ent = readdir(d))) {
        if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
        /* 构建包时跳过打包元数据目录 DEBIAN 与 rpm 转换产生的临时目录 */
        if (skip_debian_top && !rel && (!strcmp(ent->d_name, "DEBIAN") ||
            !strcmp(ent->d_name, ".dpm-rpm-convert"))) continue;
        char *nrel = rel && *rel ? dpm_path_join(rel, ent->d_name) : dpm_strdup(ent->d_name);
        char *full = dpm_path_join(root, nrel);
        struct stat st;
        if (lstat(full, &st) != 0) { free(full); free(nrel); continue; }
        /* tar 内路径使用相对路径（不含前导 /） */
        char *entry_path = dpm_strcat2("./", nrel);
        struct archive_entry *e = archive_entry_new();
        archive_entry_set_pathname(e, entry_path);
        archive_entry_set_uid(e, 0); archive_entry_set_gid(e, 0);
        archive_entry_set_uname(e, "root"); archive_entry_set_gname(e, "root");
        archive_entry_set_mtime(e, st.st_mtime, 0);
        archive_entry_set_perm(e, st.st_mode & 07777);
        if (S_ISDIR(st.st_mode)) {
            archive_entry_set_filetype(e, AE_IFDIR);
            archive_entry_set_size(e, 0);
            if (archive_write_header(a, e) != ARCHIVE_OK) ok = false;
            if (ok && !tar_add_tree(a, root, nrel, false)) ok = false;
        } else if (S_ISLNK(st.st_mode)) {
            char buf[4096]; ssize_t n = readlink(full, buf, sizeof(buf) - 1);
            if (n >= 0) { buf[n] = '\0'; archive_entry_set_symlink(e, buf); }
            archive_entry_set_filetype(e, AE_IFLNK);
            archive_entry_set_size(e, 0);
            if (archive_write_header(a, e) != ARCHIVE_OK) ok = false;
        } else if (S_ISREG(st.st_mode)) {
            archive_entry_set_filetype(e, AE_IFREG);
            archive_entry_set_size(e, (la_int64_t)st.st_size);
            if (archive_write_header(a, e) == ARCHIVE_OK) {
                FILE *in = fopen(full, "rb");
                if (in) {
                    char buf[65536]; size_t got;
                    while (ok && (got = fread(buf, 1, sizeof(buf), in)) > 0) {
                        if (archive_write_data(a, buf, got) < 0) ok = false;
                    }
                    fclose(in);
                } else ok = false;
            } else ok = false;
        }
        archive_entry_free(e);
        free(entry_path); free(full); free(nrel);
        if (!ok) break;
    }
    closedir(d);
    free(dirpath);
    return ok;
}

static bool write_tar_xz(const char *root, const char *out_path, bool skip_debian_top) {
    struct archive *a = archive_write_new();
    if (!a) return false;
    archive_write_set_format_pax_restricted(a);
    archive_write_add_filter_xz(a);
    if (archive_write_open_filename(a, out_path) != ARCHIVE_OK) {
        archive_write_free(a); return false;
    }
    bool ok = tar_add_tree(a, root, NULL, skip_debian_top);
    if (archive_write_close(a) != ARCHIVE_OK) ok = false;
    archive_write_free(a);
    return ok;
}

/* ============================ 手写 ar 容器 ============================ */
static bool ar_write_member(FILE *out, const char *name, const unsigned char *data, size_t size) {
    char hdr[60];
    memset(hdr, ' ', sizeof(hdr));
    size_t nl = strlen(name);
    if (nl > 15) nl = 15;
    memcpy(hdr, name, nl);
    hdr[nl] = '/';  /* GNU/Debian ar 成员名以 / 结尾 */
    char mtime[13], uid[7], gid[7], mode[9], sz[11];
    snprintf(mtime, sizeof(mtime), "%-12lu", (unsigned long)time(NULL));
    snprintf(uid, sizeof(uid), "%-6u", 0);
    snprintf(gid, sizeof(gid), "%-6u", 0);
    snprintf(mode, sizeof(mode), "%-8o", 0644);
    snprintf(sz, sizeof(sz), "%-10zu", size);
    memcpy(hdr + 16, mtime, 12);
    memcpy(hdr + 28, uid, 6);
    memcpy(hdr + 34, gid, 6);
    memcpy(hdr + 40, mode, 8);
    memcpy(hdr + 48, sz, 10);
    hdr[58] = '`'; hdr[59] = '\n';
    if (fwrite(hdr, 1, 60, out) != 60) return false;
    if (size && fwrite(data, 1, size, out) != size) return false;
    if (size & 1) { if (fputc('\n', out) == EOF) return false; }
    return true;
}

static bool ar_append_file(FILE *out, const char *name, const char *path) {
    char *buf = NULL; size_t len = 0;
    if (!dpm_read_file(path, &buf, &len)) return false;
    bool ok = ar_write_member(out, name, (const unsigned char *)buf, len);
    free(buf);
    return ok;
}

/* 从 control_dir（含 control 等）与 data_dir 构建 .deb */
static bool build_deb_from_dirs(const char *control_dir, const char *data_dir,
                                const char *out_deb, bool skip_debian_top) {
    char *work = dpm_temp_dir("dpm-build");
    if (!work) return false;
    char *ctrl_tar = dpm_path_join(work, "control.tar.xz");
    char *data_tar = dpm_path_join(work, "data.tar.xz");
    bool ok = write_tar_xz(control_dir, ctrl_tar, false) &&
              write_tar_xz(data_dir, data_tar, skip_debian_top);
    if (ok) {
        FILE *out = fopen(out_deb, "wb");
        if (!out) ok = false;
        else {
            ok = fwrite("!<arch>\n", 1, 8, out) == 8 &&
                 ar_write_member(out, "debian-binary", (const unsigned char *)"2.0\n", 4) &&
                 ar_append_file(out, "control.tar.xz", ctrl_tar) &&
                 ar_append_file(out, "data.tar.xz", data_tar);
            if (fclose(out) != 0) ok = false;
            if (!ok) unlink(out_deb);
        }
    }
    free(ctrl_tar); free(data_tar);
    dpm_rmtree(work); free(work);
    return ok;
}

/* ============================ RPM payload 解包 ============================ */
/* 把 cpio 条目安全写到 data_dir：路径规范化，拒绝 .. 与绝对路径 */
static bool safe_join_under(const char *root, const char *path, char **out) {
    if (!path || !*path) return false;
    const char *p = path;
    while (*p == '/') p++;
    if (!*p) return false;
    /* 逐段检查 */
    const char *seg = p;
    while (*seg) {
        const char *slash = strchr(seg, '/');
        size_t len = slash ? (size_t)(slash - seg) : strlen(seg);
        if (len == 2 && seg[0] == '.' && seg[1] == '.') return false;
        if (!slash) break;
        seg = slash + 1;
    }
    char *rel = dpm_strdup(p);
    /* 去掉 ./ 前缀 */
    while (rel[0] == '.' && rel[1] == '/') memmove(rel, rel + 2, strlen(rel) - 1);
    if (!*rel) { free(rel); return false; }
    *out = dpm_path_join(root, rel);
    free(rel);
    return true;
}

static bool unpack_rpm_payload(const char *payload_file, const char *data_dir) {
    struct archive *a = archive_read_new();
    if (!a) return false;
    archive_read_support_filter_all(a);
    archive_read_support_format_cpio(a);
    if (archive_read_open_filename(a, payload_file, 64 * 1024) != ARCHIVE_OK) {
        verbose_log("RPM payload 打开失败: %s", archive_error_string(a));
        archive_read_free(a); return false;
    }
    struct archive_entry *entry;
    bool ok = true;
    int rc;
    while ((rc = archive_read_next_header(a, &entry)) == ARCHIVE_OK) {
        const char *p = archive_entry_pathname(entry);
        char *dest = NULL;
        if (!p || !safe_join_under(data_dir, p, &dest)) continue;
        mode_t mode = (mode_t)archive_entry_perm(entry);
        if (archive_entry_filetype(entry) == AE_IFDIR) {
            dpm_mkdir_p(dest);
        } else if (archive_entry_filetype(entry) == AE_IFLNK) {
            const char *link = archive_entry_symlink(entry);
            char *parent = dpm_dirname(dest);
            dpm_mkdir_p(parent); free(parent);
            unlink(dest);
            if (link && symlink(link, dest) != 0) { /* 忽略个别冲突 */ }
        } else if (archive_entry_filetype(entry) == AE_IFREG) {
            char *parent = dpm_dirname(dest);
            dpm_mkdir_p(parent); free(parent);
            FILE *out = fopen(dest, "wb");
            if (!out) { ok = false; free(dest); break; }
            const void *buf; size_t size; la_int64_t off;
            int r;
            while ((r = archive_read_data_block(a, &buf, &size, &off)) == ARCHIVE_OK) {
                if (fwrite(buf, 1, size, out) != size) { ok = false; break; }
            }
            if (fclose(out) != 0) ok = false;
            if (r != ARCHIVE_EOF) ok = false;
            chmod(dest, mode & 07777);
        }
        free(dest);
        if (!ok) break;
    }
    if (rc != ARCHIVE_EOF) ok = false;
    archive_read_close(a);
    archive_read_free(a);
    return ok;
}

/* ============================ RPM → DEB 转换主函数 ============================ */
int rpm_convert_to_deb(const char *rpm_path, const char *out_deb, bool verbose) {
    FILE *f = fopen(rpm_path, "rb");
    if (!f) { fprintf(stderr, "错误: 无法打开 RPM 文件: %s\n", rpm_path); return -1; }
    unsigned char lead[96];
    if (fread(lead, 1, 96, f) != 96 || lead[0] != 0xed || lead[1] != 0xab ||
        lead[2] != 0xee || lead[3] != 0xdb) {
        fprintf(stderr, "错误: 不是有效的 RPM 文件（lead 校验失败）: %s\n", rpm_path);
        fclose(f); return -1;
    }
    RpmHeader sig, hdr;
    long sig_end = 0, main_off = 0, payload_off = 0;
    if (!read_rpm_header(f, 96, &sig, &sig_end)) {
        fprintf(stderr, "错误: RPM signature header 解析失败: %s\n", rpm_path);
        fclose(f); return -1;
    }
    rpm_header_free(&sig);
    main_off = (sig_end + 7) & ~7L;  /* signature header 之后补齐到 8 字节边界 */
    if (!read_rpm_header(f, main_off, &hdr, &payload_off)) {
        fprintf(stderr, "错误: RPM main header 解析失败: %s\n", rpm_path);
        fclose(f); return -1;
    }

    /* 元数据 */
    const char *rname = rpm_get_str(&hdr, RPMTAG_NAME);
    const char *rver  = rpm_get_str(&hdr, RPMTAG_VERSION);
    const char *rrel  = rpm_get_str(&hdr, RPMTAG_RELEASE);
    const char *rarch = rpm_get_str(&hdr, RPMTAG_ARCH);
    const char *rsum  = rpm_get_str(&hdr, RPMTAG_SUMMARY);
    const char *rdesc = rpm_get_str(&hdr, RPMTAG_DESCRIPTION);
    const char *rlic  = rpm_get_str(&hdr, RPMTAG_LICENSE);
    const char *rpkg  = rpm_get_str(&hdr, RPMTAG_PACKAGER);
    const char *rurl  = rpm_get_str(&hdr, RPMTAG_URL);
    const char *rfmt  = rpm_get_str(&hdr, RPMTAG_PAYLOADFORMAT);
    uint32_t epoch = rpm_get_i32(&hdr, RPMTAG_EPOCH);

    if (!rname || !rver || !rrel) {
        fprintf(stderr, "错误: RPM 缺少 Name/Version/Release 元数据: %s\n", rpm_path);
        rpm_header_free(&hdr); fclose(f); return -1;
    }
    if (rfmt && strcmp(rfmt, "cpio") != 0) {
        fprintf(stderr, "错误: 不支持的 RPM payload 格式 '%s'（仅支持 cpio）\n", rfmt);
        rpm_header_free(&hdr); fclose(f); return -1;
    }
    const char *arch = rpm_map_arch(rarch);
    if (!arch) {
        fprintf(stderr, "错误: 不支持的 RPM 架构 '%s'（无法映射为 Debian 架构）\n", rarch ? rarch : "(空)");
        rpm_header_free(&hdr); fclose(f); return -1;
    }
    char *name = rpm_sanitize_pkg_name(rname);
    char *version = rpm_sanitize_version(rver, rrel, epoch);
    char *depends = rpm_filter_deps(&hdr, RPMTAG_REQUIRENAME);
    char *provides = rpm_filter_deps(&hdr, RPMTAG_PROVIDENAME);
    char *conflicts = rpm_filter_deps(&hdr, RPMTAG_CONFLICTNAME);
    char *replaces = rpm_filter_deps(&hdr, RPMTAG_OBSOLETENAME);

    /* 构造 control 文件 */
    #define PUSH_KV(v, k, val) do { \
        const char *_k = (k), *_val = (val); \
        size_t _n = strlen(_k) + strlen(_val) + 2; \
        char *_s = malloc(_n); \
        snprintf(_s, _n, "%s%s\n", _k, _val); \
        sv_push_owned((v), _s); \
    } while (0)
    StrVec ctrl; sv_init(&ctrl);
    PUSH_KV(&ctrl, "Package: ", name);
    PUSH_KV(&ctrl, "Version: ", version);
    PUSH_KV(&ctrl, "Architecture: ", arch);
    sv_push(&ctrl, "Priority: optional\n");
    sv_push(&ctrl, "Section: utils\n");
    if (rpkg && *rpkg) PUSH_KV(&ctrl, "Maintainer: ", rpkg);
    else sv_push(&ctrl, "Maintainer: dpm RPM Converter <dpm@localhost>\n");
    if (rlic && *rlic) PUSH_KV(&ctrl, "X-RPM-License: ", rlic);
    if (rurl && *rurl && strstr(rurl, "://")) PUSH_KV(&ctrl, "Homepage: ", rurl);
    if (depends && *depends) PUSH_KV(&ctrl, "Depends: ", depends);
    if (provides && *provides) PUSH_KV(&ctrl, "Provides: ", provides);
    if (conflicts && *conflicts) PUSH_KV(&ctrl, "Conflicts: ", conflicts);
    if (replaces && *replaces) PUSH_KV(&ctrl, "Replaces: ", replaces);
    PUSH_KV(&ctrl, "Description: ", rsum ? rsum : name);
    if (rdesc && *rdesc) {
        char *desc_copy = dpm_strdup(rdesc);
        char *save = NULL;
        for (char *line = strtok_r(desc_copy, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
            char *t = dpm_trim(line);
            PUSH_KV(&ctrl, " ", *t ? t : ".");
            free(t);
        }
        free(desc_copy);
    }
    #undef PUSH_KV
    char *control_text = sv_join(&ctrl, "");
    sv_free(&ctrl);
    rpm_header_free(&hdr);

    /* 工作目录 */
    char *work = dpm_temp_dir("dpm-rpm2deb");
    if (!work) { free(control_text); free(name); free(version);
                 free(depends); free(provides); free(conflicts); free(replaces);
                 fclose(f); return -1; }
    char *ctrl_dir = dpm_path_join(work, "control");
    char *data_dir = dpm_path_join(work, "data");
    dpm_mkdir_p(ctrl_dir); dpm_mkdir_p(data_dir);
    char *ctrl_file = dpm_path_join(ctrl_dir, "control");
    bool ok = dpm_write_file(ctrl_file, control_text, strlen(control_text));
    free(ctrl_file); free(control_text);

    /* 流式复制 payload 到临时文件（从 payload_off 到 EOF） */
    if (ok) {
        char *payload_file = dpm_path_join(work, "payload.cpio");
        FILE *out = fopen(payload_file, "wb");
        if (!out || fseek(f, payload_off, SEEK_SET) != 0) ok = false;
        else {
            char buf[65536]; size_t n;
            while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
                if (fwrite(buf, 1, n, out) != n) { ok = false; break; }
            }
            if (fclose(out) != 0) ok = false;
        }
        if (ok) ok = unpack_rpm_payload(payload_file, data_dir);
        free(payload_file);
    }
    fclose(f);

    if (ok) ok = build_deb_from_dirs(ctrl_dir, data_dir, out_deb, false);
    if (verbose && ok) {
        printf("已转换 RPM→DEB: %s (%s %s, %s) -> %s\n", rpm_path, name, version, arch, out_deb);
    }
    free(ctrl_dir); free(data_dir);
    dpm_rmtree(work); free(work);
    free(name); free(version); free(depends); free(provides); free(conflicts); free(replaces);
    return ok ? 0 : -1;
}

/* ============================ dpm rpm2deb 命令 ============================ */
int cmd_rpm2deb(const char *rpm_path, const char *out_deb) {
    char *out = NULL;
    if (out_deb) out = dpm_strdup(out_deb);
    else {
        /* 默认输出到当前目录：<name>_<version>_<arch>.deb */
        FILE *f = fopen(rpm_path, "rb");
        if (!f) { fprintf(stderr, "错误: 无法打开 RPM 文件: %s\n", rpm_path); return 1; }
        unsigned char lead[96];
        if (fread(lead, 1, 96, f) != 96 || lead[0] != 0xed) { fclose(f); return 1; }
        RpmHeader sig, hdr; long sig_end = 0;
        bool good = read_rpm_header(f, 96, &sig, &sig_end);
        if (good) {
            rpm_header_free(&sig);
            long main_off = (sig_end + 7) & ~7L;
            good = read_rpm_header(f, main_off, &hdr, NULL);
        }
        fclose(f);
        if (!good) { fprintf(stderr, "错误: RPM header 解析失败\n"); return 1; }
        char *n = rpm_sanitize_pkg_name(rpm_get_str(&hdr, RPMTAG_NAME));
        char *v = rpm_sanitize_version(rpm_get_str(&hdr, RPMTAG_VERSION),
                                       rpm_get_str(&hdr, RPMTAG_RELEASE),
                                       rpm_get_i32(&hdr, RPMTAG_EPOCH));
        const char *a = rpm_map_arch(rpm_get_str(&hdr, RPMTAG_ARCH));
        size_t len = strlen(n) + strlen(v) + strlen(a ? a : "all") + 32;
        out = malloc(len);
        snprintf(out, len, "%s_%s_%s.deb", n, v, a ? a : "all");
        free(n); free(v); rpm_header_free(&hdr);
    }
    int rc = rpm_convert_to_deb(rpm_path, out, true);
    if (rc != 0) fprintf(stderr, "错误: RPM 转换失败: %s\n", rpm_path);
    free(out);
    return rc == 0 ? 0 : 1;
}

/* ============================ dpm build 命令 ============================ */
/* 从打包目录构建 .deb：目录需含 DEBIAN/control，其余为数据文件 */
int cmd_build(const char *dir, const char *out_deb) {
    struct stat st;
    if (stat(dir, &st) != 0 || !S_ISDIR(st.st_mode)) {
        fprintf(stderr, "错误: 打包目录不存在: %s\n", dir);
        return 1;
    }
    char *debian_dir = dpm_path_join(dir, "DEBIAN");
    char *control = dpm_path_join(debian_dir, "control");
    char *text = dpm_read_file_text(control);
    free(debian_dir);
    if (!text) {
        fprintf(stderr, "错误: 缺少 %s（需包含 Package/Version/Architecture/Maintainer/Description）\n", control);
        free(control); return 1;
    }
    StrMap fields; sm_init(&fields);
    char *save = NULL, *last = NULL;
    for (char *line = strtok_r(text, "\n", &save); line; line = strtok_r(NULL, "\n", &save)) {
        size_t l = strlen(line);
        if (l && line[l-1] == '\r') line[l-1] = '\0';
        if (!*line) break;
        char *colon = strchr(line, ':');
        if (!colon || colon == line) continue;
        char *k = dpm_strndup(line, (size_t)(colon - line));
        char *v = dpm_trim(colon + 1);
        sm_put(&fields, k, v);
        free(last); last = dpm_strdup(k);
        free(k); free(v);
    }
    free(last); free(text); free(control);
    const char *name = sm_get(&fields, "Package");
    const char *ver = sm_get(&fields, "Version");
    const char *arch = sm_get(&fields, "Architecture");
    if (!name || !*name || !ver || !*ver || !arch || !*arch || !dpm_valid_pkg_name(name)) {
        fprintf(stderr, "错误: DEBIAN/control 缺少有效的 Package/Version/Architecture 字段\n");
        sm_free(&fields); return 1;
    }
    char *out = NULL;
    if (out_deb) out = dpm_strdup(out_deb);
    else {
        size_t len = strlen(name) + strlen(ver) + strlen(arch) + 32;
        out = malloc(len);
        snprintf(out, len, "%s_%s_%s.deb", name, ver, arch);
    }
    /* 内核 control 元数据目录是 dir/DEBIAN，数据根目录是 dir（打包时跳过 DEBIAN） */
    char *debian_meta = dpm_path_join(dir, "DEBIAN");
    bool ok = build_deb_from_dirs(debian_meta, dir, out, true);
    if (ok) printf("已构建软件包: %s (%s %s %s)\n", out, name, ver, arch);
    else fprintf(stderr, "错误: 构建软件包失败: %s\n", out);
    free(debian_meta); free(out);
    sm_free(&fields);
    return ok ? 0 : 1;
}

/* ============================ 本地包识别：支持 .rpm ============================ */
/* 若路径是 .rpm，先转换为缓存中的 .deb，再交给 load_local_package 解析 */
char *dpm_maybe_convert_local_rpm(const char *arg) {
    if (!arg || !dpm_endswith(arg, ".rpm")) return NULL;
    char *full;
    if (arg[0] == '/') full = dpm_strdup(arg);
    else {
        char cwd[4096];
        if (!getcwd(cwd, sizeof(cwd))) return NULL;
        full = dpm_path_join(cwd, arg);
    }
    if (!dpm_file_exists(full)) { fprintf(stderr, "错误: 文件不存在: %s\n", full); free(full); return NULL; }
    char *hash = dpm_sha256_file(full);
    if (!hash) { free(full); return NULL; }
    dpm_mkdir_p(CACHE_DIR);
    char *cached = dpm_path_join(CACHE_DIR, "rpm");
    dpm_mkdir_p(cached);
    char *out = malloc(strlen(cached) + strlen(hash) + 12);
    sprintf(out, "%s/%s.deb", cached, hash);
    free(hash); free(cached);
    if (!dpm_file_exists(out)) {
        char *tmp = dpm_strcat2(out, ".tmp");
        if (rpm_convert_to_deb(full, tmp, false) != 0) {
            unlink(tmp); free(tmp); free(out); free(full); return NULL;
        }
        rename(tmp, out);
        free(tmp);
    }
    free(full);
    return out;
}
