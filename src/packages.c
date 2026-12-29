/*
 * packages.c - 包索引加载、选择、下载
 */
#define _GNU_SOURCE
#include "dpm.h"
#include <ctype.h>
#include <dirent.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static void build_newest_cache(DpmCtx *ctx);

/* ============ RFC822 段落解析：返回字段映射数组 ============ */
typedef struct { StrMap map; } Paragraph;

static Paragraph *parse_paragraphs(const char *text, size_t *out_count) {
    size_t cap = 8, count = 0;
    Paragraph *paras = calloc(cap, sizeof(Paragraph));
    StrMap cur; sm_init(&cur);
    char *last_key = NULL;
    char *line_copy = dpm_strdup(text ? text : "");
    /* 手动按 \n 分行（strtok 会吞掉空行，而空行是段落分隔符） */
    for (char *p = line_copy; *p; ) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = '\0';
        char *raw = p;
        size_t len = strlen(raw);
        if (len && raw[len-1] == '\r') raw[len-1] = '\0';
        if (*raw == '\0') {
            if (cur.count > 0) {
                if (count == cap) { cap *= 2; paras = realloc(paras, cap * sizeof(Paragraph)); }
                paras[count++].map = cur;
                sm_init(&cur);
                free(last_key); last_key = NULL;
            }
            if (!nl) break;
            p = nl + 1;
            continue;
        }
        if (isspace((unsigned char)raw[0]) && last_key) {
            /* 续行 */
            const char *v = sm_get(&cur, last_key);
            char *trimmed = dpm_trim(raw);
            char *joined = malloc((v ? strlen(v) : 0) + strlen(trimmed) + 2);
            joined[0] = '\0';
            if (v) strcpy(joined, v);
            strcat(joined, "\n");
            strcat(joined, trimmed);
            sm_put(&cur, last_key, joined);
            free(joined); free(trimmed);
        } else {
            char *colon = strchr(raw, ':');
            if (!colon || colon == raw) { if (!nl) break; p = nl + 1; continue; }
            char *key = dpm_strndup(raw, (size_t)(colon - raw));
            char *val = dpm_trim(colon + 1);
            sm_put(&cur, key, val);
            free(last_key); last_key = dpm_strdup(key);
            free(key); free(val);
        }
        if (!nl) break;
        p = nl + 1;
    }
    if (cur.count > 0) {
        if (count == cap) { cap *= 2; paras = realloc(paras, cap * sizeof(Paragraph)); }
        paras[count++].map = cur;
    } else sm_free(&cur);
    free(last_key);
    free(line_copy);
    *out_count = count;
    return paras;
}

static void free_paragraphs(Paragraph *p, size_t count) {
    for (size_t i = 0; i < count; i++) sm_free(&p[i].map);
    free(p);
}

/* 递归收集 *.Packages 文件 */
static void collect_index_files(const char *dir, StrVec *out) {
    DIR *d = opendir(dir);
    if (!d) return;
    struct dirent *ent;
    while ((ent = readdir(d))) {
        if (!strcmp(ent->d_name, ".") || !strcmp(ent->d_name, "..")) continue;
        char *full = dpm_path_join(dir, ent->d_name);
        struct stat st;
        if (stat(full, &st) == 0 && S_ISDIR(st.st_mode)) {
            collect_index_files(full, out);
        } else if (dpm_endswith(ent->d_name, ".Packages")) {
            sv_push_owned(out, full);
            continue;
        }
        free(full);
    }
    closedir(d);
}

static void free_package(Package *p) {
    free(p->name); free(p->version); free(p->filename); free(p->sha256);
    free(p->description); free(p->repo_uri); free(p->section);
    free(p->predepends); free(p->depends); free(p->provides);
    free(p->recommends); free(p->conflicts); free(p->breaks);
    free(p->local_path);
}

void free_packages(Package *arr, size_t count) {
    if (!arr) return;
    for (size_t i = 0; i < count; i++) free_package(&arr[i]);
    free(arr);
}

void load_packages(DpmCtx *ctx) {
    if (ctx->pkg_cache_loaded) return;
    ctx->pkg_cache_loaded = true;
    ctx->pkg_cache = NULL;
    ctx->pkg_cache_count = 0;
    StrVec files; sv_init(&files);
    collect_index_files(INDEX_DIR, &files);
    size_t total = 0;
    Package *all = NULL;
    size_t allcap = 0;
    for (size_t fi = 0; fi < files.count; fi++) {
        const char *idx = files.items[fi];
        /* 伴随文件：<name>.Packages.source / <name>.Packages.meta（与 update_one_index 写入一致） */
        char *sourcefile = dpm_strcat2(idx, ".source");
        char *sourceuri = dpm_read_file_text(sourcefile);
        free(sourcefile);
        if (!sourceuri) continue;
        char *text = dpm_read_file_text(idx);
        if (!text) { free(sourceuri); continue; }
        size_t pc;
        Paragraph *paras = parse_paragraphs(text, &pc);
        for (size_t i = 0; i < pc; i++) {
            StrMap *f = &paras[i].map;
            const char *name = sm_get(f, "Package");
            const char *ver = sm_get(f, "Version");
            const char *fn = sm_get(f, "Filename");
            if (!name || !ver || !fn) continue;
            if (total == allcap) { allcap = allcap ? allcap * 2 : 64; all = realloc(all, allcap * sizeof(Package)); }
            Package *p = &all[total++];
            memset(p, 0, sizeof(*p));
            p->name = dpm_strdup(name);
            p->version = dpm_strdup(ver);
            p->filename = dpm_strdup(fn);
            p->sha256 = dpm_strdup(sm_get(f, "SHA256") ? sm_get(f, "SHA256") : "");
            p->description = dpm_strdup(sm_get(f, "Description") ? sm_get(f, "Description") : "");
            p->repo_uri = dpm_strdup(sourceuri);
            const char *section = sm_get(f, "Section");
            p->section = dpm_strdup(section ? section : "");
            p->predepends = dpm_strdup(sm_get(f, "Pre-Depends") ? sm_get(f, "Pre-Depends") : "");
            p->depends = dpm_strdup(sm_get(f, "Depends") ? sm_get(f, "Depends") : "");
            p->provides = dpm_strdup(sm_get(f, "Provides") ? sm_get(f, "Provides") : "");
            p->recommends = dpm_strdup(sm_get(f, "Recommends") ? sm_get(f, "Recommends") : "");
            p->conflicts = dpm_strdup(sm_get(f, "Conflicts") ? sm_get(f, "Conflicts") : "");
            p->breaks = dpm_strdup(sm_get(f, "Breaks") ? sm_get(f, "Breaks") : "");
            const char *tags = sm_get(f, "Tag");
            p->is_meta = (section && !strcasecmp(section, "metapackages")) ||
                         (tags && strstr(tags, "role::metapackage"));
            const char *sz = sm_get(f, "Size");
            p->size = (sz && *sz) ? atol(sz) : -1;
            p->local_path = NULL;
        }
        free_paragraphs(paras, pc);
        free(text); free(sourceuri);
    }
    sv_free(&files);
    ctx->pkg_cache = all;
    ctx->pkg_cache_count = total;
    build_newest_cache(ctx);
}

/* O(N) 构建「每包名最新版本」索引，消除 GUI/CLI 中反复出现的 O(N²) 扫描 */
static void build_newest_cache(DpmCtx *ctx) {
    spm_init(&ctx->pkg_by_name);
    ctx->newest_pkgs = NULL;
    ctx->newest_count = 0;
    if (!ctx->pkg_cache_count) return;

    size_t cap = 64;
    Package **list = malloc(cap * sizeof(Package *));
    if (!list) return;
    StrPtrMap slot_of; spm_init(&slot_of);
    for (size_t i = 0; i < ctx->pkg_cache_count; i++) {
        Package *p = &ctx->pkg_cache[i];
        void *slot = spm_get(&slot_of, p->name);
        if (slot) {
            size_t k = (size_t)(uintptr_t)slot - 1;
            if (compare_versions(p->version, list[k]->version) > 0) list[k] = p;
        } else {
            if (ctx->newest_count == cap) {
                cap *= 2;
                Package **tmp = realloc(list, cap * sizeof(Package *));
                if (!tmp) break;
                list = tmp;
            }
            spm_put(&slot_of, p->name, (void *)(uintptr_t)(ctx->newest_count + 1));
            list[ctx->newest_count++] = p;
        }
    }
    spm_free(&slot_of);
    for (size_t i = 0; i < ctx->newest_count; i++)
        spm_put(&ctx->pkg_by_name, list[i]->name, list[i]);
    ctx->newest_pkgs = list;
}

/* 按包名分组，每名取最新版本，返回新的数组（深拷贝，避免 double free） */
Package *select_candidates(const char *pattern, size_t *out_count) {
    load_packages(&g_ctx);
    Package *result = calloc(g_ctx.newest_count ? g_ctx.newest_count : 1, sizeof(Package));
    if (!result) { *out_count = 0; return NULL; }
    size_t rc = 0;
    for (size_t i = 0; i < g_ctx.newest_count; i++) {
        Package *best = g_ctx.newest_pkgs[i];
        if (!dpm_pattern_match(best->name, pattern)) continue;
        Package *dst = &result[rc++];
        memset(dst, 0, sizeof(*dst));
        dst->name = dpm_strdup(best->name);
        dst->version = dpm_strdup(best->version);
        dst->filename = dpm_strdup(best->filename);
        dst->sha256 = dpm_strdup(best->sha256);
        dst->description = dpm_strdup(best->description);
        dst->repo_uri = dpm_strdup(best->repo_uri);
        dst->section = dpm_strdup(best->section ? best->section : "");
        dst->predepends = dpm_strdup(best->predepends);
        dst->depends = dpm_strdup(best->depends);
        dst->provides = dpm_strdup(best->provides);
        dst->recommends = dpm_strdup(best->recommends);
        dst->conflicts = dpm_strdup(best->conflicts);
        dst->breaks = dpm_strdup(best->breaks);
        dst->is_meta = best->is_meta;
        dst->size = best->size;
        dst->local_path = dpm_strdup(best->local_path);
    }
    *out_count = rc;
    return result;
}

Package *find_package_by_name(const char *name) {
    load_packages(&g_ctx);
    return spm_get(&g_ctx.pkg_by_name, name);
}

/* ============ 下载 ============ */
char *package_cache_path(const Package *p) {
    char *fn = dpm_basename(p->filename);
    char *path = dpm_path_join(PACKAGE_DIR, fn);
    free(fn);
    return path;
}

static char *package_relative_path(const Package *p) {
    if (!p->filename || !*p->filename || !p->sha256 || !*p->sha256) return NULL;
    char *rel = dpm_replace_all(p->filename, '\\', '/');
    while (dpm_startswith(rel, "./")) {
        char *n = dpm_strdup(rel + 2); free(rel); rel = n;
    }
    if (rel[0] == '/' || strstr(rel, "/..") || dpm_endswith(rel, "/.")) { free(rel); return NULL; }
    size_t n;
    char **segs = dpm_split_ws(rel, &n); /* 粗略：检查是否含 .. 用 strstr */
    dpm_free_strv(segs, n);
    if (strstr(rel, "../") || dpm_streq(rel, "..") || strstr(rel, "/./")) { free(rel); return NULL; }
    return rel;
}

static char *package_url(const Package *p) {
    char *rel = package_relative_path(p);
    if (!rel) return NULL;
    char *base = dpm_ensure_trailing_slash(p->repo_uri);
    char *url = dpm_strcat2(base, rel);
    free(base); free(rel);
    return url;
}

/* 下载单个包，返回缓存路径（需 free），失败 NULL
   idx/total 用于进度条显示 "[i/n] 包名" 批次计数 */
static char *download_one(Package *p, size_t idx, size_t total) {
    char *dest = package_cache_path(p);
    dpm_mkdir_p(PACKAGE_DIR);
    if (dpm_file_exists(dest) && p->sha256 && *p->sha256 && dpm_file_has_hash(dest, p->sha256)) {
        verbose_log("复用缓存包: %s", dest);
        return dest;
    }
    if (p->local_path && *p->local_path) { free(dest); return dpm_strdup(p->local_path); }
    char *url = package_url(p);
    if (!url) { free(dest); return NULL; }
    verbose_log("下载包: %s -> %s", url, dest);
    char *uuid = dpm_uuid_hex();
    char *part = malloc(strlen(dest) + strlen(uuid) + 16);
    sprintf(part, "%s.%s.part", dest, uuid);
    char label[256];
    snprintf(label, sizeof(label), "[%zu/%zu] %s", idx + 1, total, p->name);
    if (dpm_http_download(url, part, NULL, -1, -1, NULL, label) != 0) {
        free(part); free(url); free(uuid); free(dest); return NULL;
    }
    if (p->sha256 && *p->sha256 && !dpm_file_has_hash(part, p->sha256)) {
        fprintf(stderr, "错误: 软件包 %s 的 SHA256 校验失败\n", p->name);
        unlink(part); free(part); free(url); free(uuid); free(dest); return NULL;
    }
    rename(part, dest);
    unlink(part);
    free(part); free(url); free(uuid);
    return dest;
}

StrVec download_packages(Package *pkgs, size_t count) {
    StrVec result; sv_init(&result);
    for (size_t i = 0; i < count; i++) {
        /* 批次进度：GUI 用它显示总进度（单文件百分比由 http 层输出） */
        int pct = (int)(i * 100 / (count ? count : 1));
        if (dpm_progress_enabled()) {
            fprintf(stderr, "#dpm-progress download %d [%zu/%zu] %s\n", pct, i + 1, count, pkgs[i].name);
            fflush(stderr);
        }
        char *path = download_one(&pkgs[i], i, count);
        if (!path) {
            fprintf(stderr, "错误: 无法下载软件包 %s\n", pkgs[i].name);
            /* 清理已下载的 */
            sv_free(&result);
            return result;
        }
        sv_push_owned(&result, path);
        /* 下载进度条（http 层）已显示"下载 xxx [bar] 100% 完成"并换行，
           这里不再重复打印"已下载"路径——避免冗余刷屏。 */
    }
    if (dpm_progress_enabled()) {
        fprintf(stderr, "#dpm-progress download 100 [%zu/%zu] 完成\n", count, count);
        fflush(stderr);
    }
    return result;
}

/* ============ cmd_download / cmd_search / cmd_clear ============ */
int cmd_download(const char *pkg_name) {
    size_t count;
    Package *cands = select_candidates(pkg_name, &count);
    if (count == 0) { fprintf(stderr, "错误: 在软件包索引中未找到 '%s'。\n", pkg_name); free(cands); return 1; }
    StrVec files = download_packages(cands, count);
    int rc = files.count == count ? 0 : 1;
    sv_free(&files);
    free_packages(cands, count);
    return rc;
}

static void format_bytes(long bytes, char *out, size_t outsz) {
    const char *units[] = {"B", "KB", "MB", "GB", "TB"};
    double v = (double)bytes;
    int u = 0;
    while (v >= 1024 && u < 4) { v /= 1024; u++; }
    if (v == (long)v) snprintf(out, outsz, "%.0f %s", v, units[u]);
    else snprintf(out, outsz, "%.2f %s", v, units[u]);
}

int cmd_search(const char *term) {
    load_packages(&g_ctx);
    typedef struct { const char *name; Package *pkg; } Hit;
    Hit *hits = NULL;
    size_t hc = 0, hcap = 8;
    hits = calloc(hcap, sizeof(Hit));
    for (size_t i = 0; i < g_ctx.newest_count; i++) {
        Package *p = g_ctx.newest_pkgs[i];
        bool nmatch = dpm_has_wildcard(term) ? dpm_pattern_match(p->name, term)
                                              : (strcasestr(p->name, term) != NULL);
        bool dmatch = p->description && strcasestr(p->description, term);
        if (!nmatch && !dmatch) continue;
        if (hc == hcap) { hcap *= 2; hits = realloc(hits, hcap * sizeof(Hit)); }
        hits[hc].name = p->name; hits[hc].pkg = p; hc++;
        if (hc >= 200) break;
    }
    /* 按名字排序 */
    for (size_t i = 0; i < hc; i++)
        for (size_t j = i + 1; j < hc; j++)
            if (strcmp(hits[i].name, hits[j].name) > 0) { Hit t = hits[i]; hits[i] = hits[j]; hits[j] = t; }
    for (size_t i = 0; i < hc; i++) {
        const char *desc = hits[i].pkg->description ? hits[i].pkg->description : "";
        const char *nl = strchr(desc, '\n');
        size_t dl = nl ? (size_t)(nl - desc) : strlen(desc);
        printf("%-36s %-18s %.*s\n", hits[i].name, hits[i].pkg->version, (int)dl, desc);
    }
    printf("找到 %zu 个软件包。\n", hc);
    free(hits);
    return 0;
}

int cmd_clear(void) {
    DIR *d = opendir(PACKAGE_DIR);
    if (!d) { printf("没有已下载的软件包缓存。\n"); return 0; }
    StrVec files; sv_init(&files);
    struct dirent *ent;
    long total = 0;
    while ((ent = readdir(d))) {
        if (!dpm_endswith(ent->d_name, ".deb")) continue;
        char *full = dpm_path_join(PACKAGE_DIR, ent->d_name);
        struct stat st;
        if (stat(full, &st) == 0) { sv_push_owned(&files, full); total += st.st_size; }
        else free(full);
    }
    closedir(d);
    char sz[32]; format_bytes(total, sz, sizeof(sz));
    printf("将清理 %zu 个已下载软件包，释放 %s。\n", files.count, sz);
    if (!confirm_action("是否继续？[y/N] ")) { sv_free(&files); return 0; }
    for (size_t i = 0; i < files.count; i++) unlink(files.items[i]);
    printf("已清理 %zu 个软件包。\n", files.count);
    sv_free(&files);
    return 0;
}
